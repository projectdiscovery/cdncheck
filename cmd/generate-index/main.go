package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/cdncheck/generate"
	"github.com/projectdiscovery/utils/errkit"
	"gopkg.in/yaml.v3"
)

var (
	input  = flag.String("input", "provider.yaml", "provider file for processing")
	output = flag.String("output", "sources_data.json", "output file for generated sources")
	token     = flag.String("token", "", "Token for the ipinfo service")
	pdcpToken = flag.String("pdcp-key", "", "API key for the ProjectDiscovery Cloud Platform (asnmap) service")
	strict    = flag.Bool("strict", true, "exit non-zero if any provider source failed (set to false to keep legacy lenient behaviour)")
	previous  = flag.String("previous", "", "sources file of an earlier run, a provider with a failing source keeps its ranges from there")
)

func main() {
	flag.Parse()

	if err := process(); err != nil {
		log.Fatalf("[error] Could not process: %s\n", err)
	}
}

func process() error {
	options := &generate.Options{}
	options.ParseFromEnv()
	if *token != "" && options.IPInfoToken == "" {
		options.IPInfoToken = *token
	}
	if *pdcpToken != "" && options.PDCPApiKey == "" {
		options.PDCPApiKey = *pdcpToken
	}

	categories, err := parseCategoriesFromFile()
	if err != nil {
		return err
	}
	if *previous != "" {
		if options.Previous, err = parseSourcesFromFile(*previous); err != nil {
			return err
		}
	}

	compiled, compileErr := categories.Compile(options)
	if compileErr != nil {
		log.Printf("[warn] one or more provider sources failed: %s", compileErr)
	}

	outputFile, err := os.Create(*output)
	if err != nil {
		return errors.Wrap(err, "could not create output file")
	}
	defer func() {
		_ = outputFile.Close()
	}()

	data := cdncheck.InputCompiled{}
	if len(compiled.Common) > 0 {
		for provider, items := range compiled.Common {
			fmt.Printf("[common/fqdn] Defined %d items for %s\n", len(items), provider)
		}
		data.Common = compiled.Common
	}
	if len(compiled.CDN) > 0 {
		for provider, items := range compiled.CDN {
			fmt.Printf("[cdn] Got %d items for %s\n", len(items), provider)
		}
		data.CDN = compiled.CDN
	}

	if len(compiled.WAF) > 0 {
		for provider, items := range compiled.WAF {
			fmt.Printf("[waf] Got %d items for %s\n", len(items), provider)
		}
		data.WAF = compiled.WAF
	}

	if len(compiled.Cloud) > 0 {
		for provider, items := range compiled.Cloud {
			fmt.Printf("[cloud] Got %d items for %s\n", len(items), provider)
		}
		data.Cloud = compiled.Cloud
	}
	jsonData, err := json.Marshal(data)
	if err != nil {
		return errors.Wrap(err, "could not marshal json")
	}
	_, err = outputFile.Write(jsonData)
	if err != nil {
		return errors.Wrap(err, "could not write to output file")
	}
	if *strict && compileErr != nil {
		return errors.Wrap(compileErr, "provider source failures (use -strict=false to ignore)")
	}
	return nil
}

func parseCategoriesFromFile() (*generate.Categories, error) {
	file, err := os.Open(*input)
	if err != nil {
		return nil, errkit.Wrap(err, "could not read input.yaml file")
	}
	defer func() {
		_ = file.Close()
	}()

	categories := &generate.Categories{}
	if err := yaml.NewDecoder(file).Decode(categories); err != nil {
		return nil, errors.Wrap(err, "could not decode input.yaml file")
	}
	return categories, nil
}

func parseSourcesFromFile(path string) (*cdncheck.InputCompiled, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "could not read previous sources file")
	}
	sources := &cdncheck.InputCompiled{}
	if err := json.Unmarshal(content, sources); err != nil {
		return nil, errors.Wrap(err, "could not decode previous sources file")
	}
	return sources, nil
}
