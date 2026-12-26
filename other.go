package cdncheck

import (
	"sort"
	"strings"
	"sync"
)

// suffixToSource maps each known CNAME suffix to its provider. It is built
// once per process and shared by every client, so it is never written after
// the first lookup.
var suffixToSource = sync.OnceValue(func() map[string]string {
	suffixes := make(map[string]string)
	// a suffix can be listed under several providers; visit them in a
	// fixed order so the same one wins on every run
	sources := make([]string, 0, len(generatedData.Common))
	for source := range generatedData.Common {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	for _, source := range sources {
		for _, suffix := range generatedData.Common[source] {
			if _, ok := suffixes[suffix]; !ok {
				suffixes[suffix] = source
			}
		}
	}
	return suffixes
})

// cdnCnameDomains maps CNAME suffixes that belong to CDNs to the provider
// name reported for them. It is checked before the common suffix table so
// CDN CNAMEs are not reported as WAF matches.
var cdnCnameDomains = map[string]string{
	"cloudfront.net": "cloudfront",
}

// cdnWappalyzerTechnologies contains a map of wappalyzer technologies to cdns
var cdnWappalyzerTechnologies = map[string]string{
	"imperva":    "imperva",
	"incapsula":  "incapsula",
	"cloudflare": "cloudflare",
	"cloudfront": "amazon",
	// the names wappalyzer reports
	"amazon cloudfront":                      "amazon",
	"f5 bigip":                               "f5",
	"f5 distributed cloud services":          "f5",
	"akamai":                                 "akamai",
	"fastly":                                 "fastly",
	"sucuri":                                 "sucuri",
	"reblaze":                                "reblaze",
	"stackpath":                              "stackpath",
	"bunny":                                  "bunny",
	"bunnycdn":                               "bunny",
	"cdn77":                                  "cdn77",
	"keycdn":                                 "keycdn",
	"vercel":                                 "vercel",
	"netlify":                                "netlify",
	"azure cdn":                              "azure",
	"cachefly":                               "cachefly",
	"edgecast":                               "edgecast",
	"limelight":                              "limelight",
	"ddos-guard":                             "ddos-guard",
	"arvancloud":                             "arvancloud",
	"qrator":                                 "qrator",
	"section.io":                             "section.io",
	"f5 big-ip":                              "f5",
	"f5 big-ip access policy manager":        "f5",
	"f5 big-ip local traffic manager":        "f5",
	"f5 big-ip application security manager": "f5",
	"f5 distributed cloud":                   "f5",
}

// CheckSuffix checks if any fqdn ends with a known CDN or WAF suffix.
func (c *Client) CheckSuffix(fqdns ...string) (isCDN bool, provider string, itemType string, err error) {
	suffixes := suffixToSource()
	for _, fqdn := range fqdns {
		trimmed := strings.ToLower(strings.TrimSuffix(fqdn, "."))
		// An entry that is not a valid name must not hide the remaining ones.
		parts := strings.Split(trimmed, ".")
		if !validLabels(parts) {
			continue
		}
		for i := 0; i < len(parts); i++ {
			candidate := strings.Join(parts[i:], ".")
			if discovered, ok := cdnCnameDomains[candidate]; ok {
				return true, discovered, "cdn", nil
			}
			if discovered, ok := suffixes[candidate]; ok {
				return true, discovered, "waf", nil
			}
		}
	}
	return false, "", "", nil
}

// validLabels reports whether every label is non-empty. Unlike
// publicsuffix.Parse it accepts names that are themselves public suffixes,
// such as cloudfront.net, which are valid suffixes to match.
func validLabels(parts []string) bool {
	for _, label := range parts {
		if label == "" {
			return false
		}
	}
	return true
}

// CheckWappalyzer checks if the wappalyzer detection are a part of CDN
func (c *Client) CheckWappalyzer(data map[string]struct{}) (isCDN bool, provider string, err error) {
	// several detected technologies can be CDNs; visit them in a fixed
	// order so the same provider is reported on every run
	technologies := make([]string, 0, len(data))
	for technology := range data {
		technologies = append(technologies, technology)
	}
	sort.Strings(technologies)
	for _, technology := range technologies {
		if name, _, found := strings.Cut(technology, ":"); found {
			technology = name
		}
		technology = strings.ToLower(technology)
		if discovered, ok := cdnWappalyzerTechnologies[technology]; ok {
			return true, discovered, nil
		}
	}
	return false, "", nil
}
