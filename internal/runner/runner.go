package runner

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/logrusorgru/aurora"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr"
	iputils "github.com/projectdiscovery/utils/ip"
)

type Runner struct {
	options   *Options
	cdnclient *cdncheck.Client
	aurora    *aurora.Aurora
	writer    *OutputWriter
	readErr   error
}

func NewRunner(options *Options) *Runner {
	standardWriter := aurora.NewAurora(!options.NoColor)
	client, err := cdncheck.NewWithOpts(options.MaxRetries, options.Resolvers)
	if err != nil {
		gologger.Fatal().Msgf("failed to create cdncheck client: %v", err)
	}
	runner := &Runner{
		options:   options,
		cdnclient: client,
		aurora:    &standardWriter,
	}
	return runner
}

func (r *Runner) Run() (retErr error) {
	err := r.configureOutput()
	if err != nil {
		return errors.Wrap(err, "could not configure output")
	}
	defer func() {
		if closeErr := r.writer.Close(); closeErr != nil && retErr == nil {
			retErr = errors.Wrap(closeErr, "could not close output")
		}
	}()
	threads := r.options.Threads
	if threads <= 0 {
		threads = 1
	}
	output := make(chan Output, threads)
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go r.process(output, wg)
	wg.Add(1)
	go r.waitForData(output, wg)
	wg.Wait()
	if r.readErr != nil {
		return errors.Wrap(r.readErr, "could not read input")
	}
	if err := r.writer.Err(); err != nil {
		return errors.Wrap(err, "could not write output")
	}
	return nil
}

func (r *Runner) SetWriter(writer io.Writer) error {
	outputWriter, err := NewOutputWriter()
	if err != nil {
		return err
	}
	outputWriter.AddWriters(writer)
	r.writer = outputWriter
	return nil
}

func (r *Runner) process(output chan Output, wg *sync.WaitGroup) {
	defer wg.Done()
	defer close(output)

	threads := r.options.Threads
	if threads <= 0 {
		threads = 1
	}

	tasks := make(chan string, threads)
	var workerWg sync.WaitGroup

	for i := 0; i < threads; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			for item := range tasks {
				r.processInputItemSingle(item, output)
			}
		}()
	}

	sendItem := func(input string) {
		input = strings.TrimSpace(input)
		if input == "" {
			return
		}
		if _, ipRange, _ := net.ParseCIDR(input); ipRange != nil {
			cidrInputs, err := mapcidr.IPAddressesAsStream(input)
			if err != nil {
				if r.options.Verbose {
					gologger.Error().Msgf("Could not parse cidr %s: %s", input, err)
				}
				return
			}
			for cidr := range cidrInputs {
				tasks <- cidr
			}
		} else {
			tasks <- input
		}
	}

	for _, target := range r.options.Inputs {
		sendItem(target)
	}
	if r.options.HasStdin {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			text := scanner.Text()
			if text != "" {
				sendItem(text)
			}
		}
		r.readErr = scanner.Err()
	}

	close(tasks)
	workerWg.Wait()
}

func (r *Runner) waitForData(output chan Output, wg *sync.WaitGroup) {
	defer wg.Done()
	var cdnCount, wafCount, cloudCount, total int
	for receivedData := range output {
		total++
		if receivedData.Cdn {
			cdnCount++
		} else if receivedData.Waf {
			wafCount++
		} else if receivedData.Cloud {
			cloudCount++
		}

		if r.options.OnResult != nil {
			r.options.OnResult(receivedData)
		}

		if r.options.Json {
			r.writer.WriteJSON(receivedData)
		} else if r.options.Response && !r.options.Exclude {
			r.writer.WriteString(receivedData.String())
		} else {
			r.writer.WriteString(receivedData.Input)
		}
	}

	// show summary to user
	sw := *r.aurora
	if r.options.Exclude {
		// excluded runs print the hosts that matched nothing, so the
		// provider counts are always zero
		if total < 1 {
			gologger.Info().Msgf("No results found.")
		} else {
			gologger.Info().Msgf("Found result: %d (not CDN, WAF or cloud)", total)
		}
		return
	}
	if (cdnCount + wafCount + cloudCount) < 1 {
		gologger.Info().Msgf("No results found.")
		return
	}
	var builder strings.Builder
	_, _ = fmt.Fprintf(&builder, "Found result: %v", (cdnCount + cloudCount + wafCount))
	builder.WriteString(" (")
	if cdnCount > 0 {
		_, _ = fmt.Fprintf(&builder, "%s %v", sw.BrightBlue("CDN:").String(), cdnCount)
	}
	if cloudCount > 0 {
		if cdnCount > 0 {
			builder.WriteString(", ")
		}
		_, _ = fmt.Fprintf(&builder, "%s %v", sw.BrightGreen("CLOUD:").String(), cloudCount)
	}
	if wafCount > 0 {
		if cdnCount > 0 || cloudCount > 0 {
			builder.WriteString(", ")
		}
		_, _ = fmt.Fprintf(&builder, "%s %v", sw.Yellow("WAF:").String(), wafCount)
	}
	builder.WriteString(")")
	gologger.Info().Msg(builder.String())
}

func (r *Runner) configureOutput() error {
	if r.writer != nil {
		return nil
	}
	outputWriter, err := NewOutputWriter()
	if err != nil {
		return err
	}
	if r.options.OnResult != nil {
		r.writer = outputWriter
		return nil
	}
	// the writer closes its outputs when the run ends, stdout must stay open
	outputWriter.AddWriters(struct{ io.Writer }{os.Stdout})
	if r.options.Output != "" {
		outputFile, err := os.Create(r.options.Output)
		if err != nil {
			return err
		}
		outputWriter.AddWriters(plainWriter{outputFile})
	}
	r.writer = outputWriter
	return nil
}

func (r *Runner) processInputItemSingle(item string, output chan Output) {
	data := Output{
		aurora: r.aurora,
		Input:  item,
	}

	var matched bool
	var provider, itemType string
	var err error

	// lookups use the bare host, while the output keeps the input as given
	host := normalizeInput(item)
	var targetIp string
	if iputils.IsIP(host) {
		matched, provider, itemType, err = r.cdnclient.Check(net.ParseIP(host))
		targetIp = host
	} else {
		matched, provider, itemType, targetIp, err = r.checkDomain(host)
	}
	if err != nil {
		if r.options.Exclude {
			// excluded runs leave out hosts whose lookup failed, so name them
			// even without -verbose; the error level shows at the default level
			gologger.Error().Label("WRN").Msgf("Skipped %s, could not check it: %s", item, err)
		} else if r.options.Verbose {
			gologger.Error().Msgf("Could not check domain cdn %s: %s", item, err)
		}
	}

	data.itemType = itemType
	data.IP = targetIp
	data.Timestamp = time.Now()

	if r.options.Exclude {
		if err == nil && !matched {
			if data.IP == "" {
				gologger.Error().Label("WRN").Msgf("Skipped %s, could not check it: no DNS records found", item)
				return
			}
			output <- data
		}
		return
	}

	switch itemType {
	case "cdn":
		data.Cdn = matched
		data.CdnName = provider
	case "cloud":
		data.Cloud = matched
		data.CloudName = provider
	case "waf":
		data.Waf = matched
		data.WafName = provider
	}
	if skipped := filterIP(r.options, data); skipped {
		return
	}
	if matched := matchIP(r.options, data); !matched {
		return
	}
	switch {
	case r.options.Cdn && data.itemType == "cdn", r.options.Cloud && data.itemType == "cloud", r.options.Waf && data.itemType == "waf":
		{
			output <- data
		}
	case (!r.options.Cdn && !r.options.Waf && !r.options.Cloud) && matched:
		{
			output <- data
		}
	}
}

// checkDomain resolves host once, checks the answer and returns the address
// shown in the output. The lookup error is returned so it can be reported.
func (r *Runner) checkDomain(host string) (matched bool, provider, itemType, targetIp string, err error) {
	dnsData, err := r.cdnclient.GetDnsData(host)
	if err != nil {
		return false, "", "", "", err
	}
	if len(dnsData.AAAA) > 0 {
		targetIp = dnsData.AAAA[0]
	} else if len(dnsData.A) > 0 {
		targetIp = dnsData.A[0]
	}
	matched, provider, itemType, err = r.cdnclient.CheckDomainWithDNSData(host, dnsData)
	return matched, provider, itemType, targetIp, err
}

// normalizeInput trims whitespace and drops the scheme, path and port from an
// input line, leaving the host or IP.
func normalizeInput(input string) string {
	input = strings.TrimSpace(input)
	if input == "" {
		return ""
	}
	if _, ipRange, _ := net.ParseCIDR(input); ipRange != nil {
		return input
	}
	// a "://" after the first "/", "?" or "#" is in the path or query, not a scheme
	if j := strings.Index(input, "://"); j >= 0 && strings.IndexAny(input, "/?#") > j {
		if u, err := url.Parse(input); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		return input
	}
	// protocol-relative input such as "//host/path"
	input = strings.TrimPrefix(input, "//")
	// without a scheme the path, query and fragment start at the first
	// "/", "?" or "#" (a CIDR was returned above, and an IPv6 address has none)
	if i := strings.IndexAny(input, "/?#"); i > 0 && !isMalformedCIDR(input, i) {
		input = input[:i]
	}
	if iputils.IsIP(input) {
		return input
	}
	if host, port, err := net.SplitHostPort(input); err == nil && host != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			return host
		}
	}
	if strings.HasPrefix(input, "[") && strings.HasSuffix(input, "]") {
		if inner := input[1 : len(input)-1]; iputils.IsIP(inner) {
			return inner
		}
	}
	return input
}

// isMalformedCIDR reports whether input looks like an IP range that failed
// net.ParseCIDR, such as "1.1.1.0/33", with i the index of its "/".
func isMalformedCIDR(input string, i int) bool {
	prefix := input[i+1:]
	return input[i] == '/' && prefix != "" && strings.Trim(prefix, "0123456789") == "" && iputils.IsIP(input[:i])
}

func matchIP(options *Options, data Output) bool {
	if len(options.MatchCdn) == 0 && len(options.MatchCloud) == 0 && len(options.MatchWaf) == 0 {
		return true
	}
	if len(options.MatchCdn) > 0 && data.itemType == "cdn" {
		if providerListed(options.MatchCdn, data.CdnName) {
			return true
		}
	}
	if len(options.MatchCloud) > 0 && data.itemType == "cloud" {
		if providerListed(options.MatchCloud, data.CloudName) {
			return true
		}
	}
	if len(options.MatchWaf) > 0 && data.itemType == "waf" {
		if providerListed(options.MatchWaf, data.WafName) {
			return true
		}
	}
	return false
}

func filterIP(options *Options, data Output) bool {
	if len(options.FilterCdn) == 0 && len(options.FilterCloud) == 0 && len(options.FilterWaf) == 0 {
		return false
	}
	if len(options.FilterCdn) > 0 && data.itemType == "cdn" {
		if providerListed(options.FilterCdn, data.CdnName) {
			return true
		}
	}
	if len(options.FilterCloud) > 0 && data.itemType == "cloud" {
		if providerListed(options.FilterCloud, data.CloudName) {
			return true
		}
	}
	if len(options.FilterWaf) > 0 && data.itemType == "waf" {
		if providerListed(options.FilterWaf, data.WafName) {
			return true
		}
	}
	return false
}

// providerListed reports whether name is one of the providers given on the
// command line. Provider names are compared without regard to case or
// surrounding spaces, so -mwaf Cloudflare matches the cloudflare provider.
func providerListed(providers []string, name string) bool {
	name = strings.TrimSpace(name)
	for _, provider := range providers {
		if strings.EqualFold(strings.TrimSpace(provider), name) {
			return true
		}
	}
	return false
}
