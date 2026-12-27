package generate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/ipinfo/go/v2/ipinfo"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/mapcidr"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var asnmapURL = "https://asn.projectdiscovery.io/api/v1/asn"

var cidrRegex = regexp.MustCompile(`(([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]{1,3})|(((([0-9A-Fa-f]{1,4}:){7}([0-9A-Fa-f]{1,4}|:))|(([0-9A-Fa-f]{1,4}:){6}(:[0-9A-Fa-f]{1,4}|((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(([0-9A-Fa-f]{1,4}:){5}(((:[0-9A-Fa-f]{1,4}){1,2})|:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|(([0-9A-Fa-f]{1,4}:){4}(((:[0-9A-Fa-f]{1,4}){1,3})|((:[0-9A-Fa-f]{1,4})?:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9A-Fa-f]{1,4}:){3}(((:[0-9A-Fa-f]{1,4}){1,4})|((:[0-9A-Fa-f]{1,4}){0,2}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9A-Fa-f]{1,4}:){2}(((:[0-9A-Fa-f]{1,4}){1,5})|((:[0-9A-Fa-f]{1,4}){0,3}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(([0-9A-Fa-f]{1,4}:){1}(((:[0-9A-Fa-f]{1,4}){1,6})|((:[0-9A-Fa-f]{1,4}){0,4}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|(:(((:[0-9A-Fa-f]{1,4}){1,7})|((:[0-9A-Fa-f]{1,4}){0,5}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))(%.+)?\/[0-9]{1,3}))`)

func getValidateCidrs(cidrs []string) []string {
	var output []string

	for _, cidr := range cidrs {
		_, err := netip.ParsePrefix(cidr)
		if err == nil {
			output = append(output, cidr)
		} else {
			fmt.Printf("skipping '%v' err: %v\n", cidr, err)
		}
	}

	return output
}

// Compile returns the compiled form of an input structure.
//
// Per-provider/per-source failures are accumulated and returned as a joined
// error. The compiled result is still returned alongside the error so callers
// can decide whether to use a partially populated dataset. A provider with a
// failing source also keeps its ranges of options.Previous, if set.
func (c *Categories) Compile(options *Options) (*cdncheck.InputCompiled, error) {
	compiled := &cdncheck.InputCompiled{
		CDN:    make(map[string][]string),
		WAF:    make(map[string][]string),
		Cloud:  make(map[string][]string),
		Common: make(map[string][]string),
	}
	var errs []error
	failed := make(map[string][]string) // providers missing a source, per category
	if c.CDN != nil {
		providers, err := c.CDN.fetchInputItem(options, compiled.CDN)
		if err != nil {
			log.Printf("[err] cdn: %s\n", err)
			errs = append(errs, fmt.Errorf("cdn: %w", err))
		}
		failed["cdn"] = providers
	}
	if c.WAF != nil {
		providers, err := c.WAF.fetchInputItem(options, compiled.WAF)
		if err != nil {
			log.Printf("[err] waf: %s\n", err)
			errs = append(errs, fmt.Errorf("waf: %w", err))
		}
		failed["waf"] = providers
	}
	if c.Cloud != nil {
		providers, err := c.Cloud.fetchInputItem(options, compiled.Cloud)
		if err != nil {
			log.Printf("[err] cloud: %s\n", err)
			errs = append(errs, fmt.Errorf("cloud: %w", err))
		}
		failed["cloud"] = providers
	}
	if c.Common != nil {
		compiled.Common = c.Common.FQDN
	}

	// Fetch custom scraper data and merge
	for dataType, scraper := range scraperTypeToScraperMap {
		var data map[string][]string

		switch dataType {
		case "cdn":
			data = compiled.CDN
		case "waf":
			data = compiled.WAF
		case "cloud":
			data = compiled.Cloud
		default:
			panic(fmt.Sprintf("invalid datatype %s specified", dataType))
		}
		for _, item := range scraper {
			if response, err := item.scraper(http.DefaultClient); err != nil {
				log.Printf("[err] scraper %s/%s: %s\n", dataType, item.name, err)
				errs = append(errs, fmt.Errorf("scraper %s/%s: %w", dataType, item.name, err))
				failed[dataType] = append(failed[dataType], item.name)
			} else {
				data[item.name] = appendUniqueCIDRs(data[item.name], response)
			}
		}
	}
	// before the exclusion below, which needs both google providers
	if options.Previous != nil {
		keepPreviousCIDRs(compiled.CDN, options.Previous.CDN, failed["cdn"])
		keepPreviousCIDRs(compiled.WAF, options.Previous.WAF, failed["waf"])
		keepPreviousCIDRs(compiled.Cloud, options.Previous.Cloud, failed["cloud"])
	}
	if err := excludeGoogleCloudFromCDN(compiled); err != nil {
		log.Printf("[err] exclude google cloud from cdn: %s\n", err)
		errs = append(errs, fmt.Errorf("exclude google cloud from cdn: %w", err))
	}
	return compiled, errors.Join(errs...)
}

// fetchInputItem fetches input items and writes data to map.
//
// On per-item failure the loop continues so a single unreachable URL or ASN
// does not drop the rest of the providers in this category. All errors are
// joined and returned at the end. Multiple URLs/ASNs declared for the same
// provider are merged (deduped) instead of overwritten. The providers that are
// missing a source are returned, also the ones with an ASN if there is no token
// to look it up, which is not an error.
func (c *Category) fetchInputItem(options *Options, data map[string][]string) ([]string, error) {
	var errs []error
	var failed []string
	for provider, cidrs := range c.CIDR {
		data[provider] = appendUniqueCIDRs(data[provider], cidrs)
	}
	for provider, urls := range c.URLs {
		for _, item := range urls {
			cidrs, err := getCIDRFromURL(item)
			if err != nil {
				log.Printf("[err] url %s (%s): %s\n", provider, item, err)
				errs = append(errs, fmt.Errorf("url %s (%s): %w", provider, item, err))
				failed = append(failed, provider)
				continue
			}
			data[provider] = appendUniqueCIDRs(data[provider], cidrs)
		}
	}
	if !options.HasAuthInfo() {
		for provider, asn := range c.ASN {
			if len(asn) == 0 {
				continue
			}
			log.Printf("[err] asn %s: skipped, no ipinfo token or PDCP API key\n", provider)
			failed = append(failed, provider)
		}
		return failed, errors.Join(errs...)
	}
	for provider, asn := range c.ASN {
		for _, item := range asn {
			var cidrs []string
			var err error
			if options.PDCPApiKey != "" {
				cidrs, err = getASNMapASN(options.HTTPClient, options.PDCPApiKey, item)
			} else if options.IPInfoToken != "" {
				cidrs, err = getIpInfoASN(options.HTTPClient, options.IPInfoToken, item)
			}
			if err != nil {
				log.Printf("[err] asn %s (%s): %s\n", provider, item, err)
				errs = append(errs, fmt.Errorf("asn %s (%s): %w", provider, item, err))
				failed = append(failed, provider)
				continue
			}
			data[provider] = appendUniqueCIDRs(data[provider], cidrs)
		}
	}
	return failed, errors.Join(errs...)
}

var errNoCidrFound = errors.New("no cidrs found for url")

// asnNumber returns the bare ASN number of a provider file entry. The entry may
// be written as "AS13335", "as13335" or "13335", and both ASN sources have to
// accept the same forms.
func asnNumber(asn string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(asn)), "as")
}

// getASNMapASN returns cidrs for an ASN using ProjectDiscovery's asnmap service
func getASNMapASN(httpClient *http.Client, pdcpKey string, asn string) ([]string, error) {
	if pdcpKey == "" {
		return nil, errors.New("pdcp auth token not specified")
	}
	cleanASN := asnNumber(asn)
	reqURL := fmt.Sprintf("%s?asn=%s", asnmapURL, cleanASN)
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-PDCP-Key", pdcpKey)
	req.Header.Set("User-Agent", "cdncheck-generate-index")

	client := httpClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("unauthorized: invalid or missing PDCP API key")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("asnmap returned status %s", resp.Status)
	}

	type ASNMapResponse struct {
		FirstIP string `json:"first_ip"`
		LastIP  string `json:"last_ip"`
	}

	var results []ASNMapResponse
	if err := json.NewDecoder(resp.Body).Decode(&results); err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, errNoCidrFound
	}

	var cidrs []string
	for _, res := range results {
		first := net.ParseIP(res.FirstIP)
		last := net.ParseIP(res.LastIP)
		if first == nil || last == nil {
			continue
		}
		ipnets, err := mapcidr.GetCIDRFromIPRange(first, last)
		if err != nil {
			continue
		}
		for _, ipnet := range ipnets {
			cidrs = append(cidrs, ipnet.String())
		}
	}
	if len(cidrs) == 0 {
		return nil, errNoCidrFound
	}
	return cidrs, nil
}

// getIpInfoASN returns cidrs for an ASN from ipinfo using a token
func getIpInfoASN(httpClient *http.Client, token string, asn string) ([]string, error) {
	if token == "" {
		return nil, errors.New("ipinfo auth token not specified")
	}
	// ipinfo.GetASNDetails only accepts the upper case "AS" form, so hand it
	// the canonical name of whatever the provider file says.
	number := asnNumber(asn)
	if number == "" {
		return nil, fmt.Errorf("invalid ASN %q", asn)
	}
	ipinfoClient := ipinfo.NewClient(httpClient, nil, token)
	info, err := ipinfoClient.GetASNDetails("AS" + number)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errNoCidrFound
	}
	var cidrs []string
	for _, prefix := range info.Prefixes {
		cidrs = append(cidrs, prefix.Netblock)
	}
	for _, prefix := range info.Prefixes6 {
		cidrs = append(cidrs, prefix.Netblock)
	}
	if len(cidrs) == 0 {
		return nil, errNoCidrFound
	}
	return cidrs, nil
}

// getCIDRFromURL scrapes CIDR ranges for a URL using a regex
func getCIDRFromURL(URL string) ([]string, error) {
	retried := false
retry:
	req, err := http.NewRequest(http.MethodGet, URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// if the body type is HTML, retry with the first json link in the page (special case for Azure download page to find changing URLs)
	if stringsutil.ContainsAnyI(resp.Header.Get("Content-Type"), "text/html") && !retried {
		var extractedURL string
		docReader, err := goquery.NewDocumentFromReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		docReader.Find("a").Each(func(i int, item *goquery.Selection) {
			src, ok := item.Attr("href")
			if ok && stringsutil.ContainsAny(src, "ServiceTags_Public_") && extractedURL == "" {
				extractedURL = src
			}
		})
		URL = extractedURL
		retried = true
		goto retry
	}

	body := string(data)

	cidrs := getValidateCidrs(cidrRegex.FindAllString(body, -1))
	if len(cidrs) == 0 {
		return nil, errNoCidrFound
	}
	return cidrs, nil
}
