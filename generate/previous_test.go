package generate

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/cdncheck"
	"github.com/stretchr/testify/require"
)

// A provider keeps its previous ranges when one of its sources fails, and only
// then. The test goes through every combination of failing sources.
func TestCompile_KeepsPreviousCIDRsOfFailedProviders(t *testing.T) {
	const (
		fromURL     = "192.0.2.0/24"
		fromASN     = "198.51.100.0/24"
		fromScraper = "203.0.113.0/24"
		earlier     = "233.252.0.0/24"
	)

	var urlFails, asnFails, scraperFails bool
	mux := http.NewServeMux()
	mux.HandleFunc("/url", func(w http.ResponseWriter, _ *http.Request) {
		if urlFails {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprintln(w, fromURL)
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, fromURL)
	})
	mux.HandleFunc("/asn", func(w http.ResponseWriter, _ *http.Request) {
		if asnFails {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(w, `[{"first_ip":"198.51.100.0","last_ip":"198.51.100.255"}]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	oldURL, oldScrapers := asnmapURL, scraperTypeToScraperMap
	defer func() { asnmapURL, scraperTypeToScraperMap = oldURL, oldScrapers }()
	asnmapURL = srv.URL + "/asn"

	for _, category := range []string{"cdn", "waf", "cloud"} {
		scraperTypeToScraperMap = map[string][]scraperNameFuncPair{
			category: {{name: "provider", scraper: func(*http.Client) ([]string, error) {
				if scraperFails {
					return nil, errors.New("scraper failed")
				}
				return []string{fromScraper}, nil
			}}},
		}
		for failures := range 8 {
			urlFails, asnFails, scraperFails = failures&1 != 0, failures&2 != 0, failures&4 != 0
			for _, withPrevious := range []bool{false, true} {
				name := fmt.Sprintf("%s url fails %v, asn fails %v, scraper fails %v, previous %v", category, urlFails, asnFails, scraperFails, withPrevious)
				t.Run(name, func(t *testing.T) {
					input := &Category{
						URLs: map[string][]string{"provider": {srv.URL + "/url"}, "other": {srv.URL + "/other"}},
						ASN:  map[string][]string{"provider": {"AS64496"}, "new": {"AS64497"}},
					}
					options := &Options{PDCPApiKey: "key"}
					if withPrevious {
						// "other" never fails, so its earlier range has to go
						data := map[string][]string{"provider": {earlier, fromURL}, "other": {earlier}}
						options.Previous = &cdncheck.InputCompiled{CDN: data, WAF: data, Cloud: data}
					}
					categories := &Categories{}
					switch category {
					case "cdn":
						categories.CDN = input
					case "waf":
						categories.WAF = input
					case "cloud":
						categories.Cloud = input
					}

					compiled, err := categories.Compile(options)
					require.Equal(t, failures != 0, err != nil, "failures must still be reported: %v", err)

					var want []string
					if !urlFails {
						want = append(want, fromURL)
					}
					if !asnFails {
						want = append(want, fromASN)
					}
					if !scraperFails {
						want = append(want, fromScraper)
					}
					if withPrevious && failures != 0 {
						want = append(want, earlier)
						if urlFails {
							want = append(want, fromURL)
						}
					}
					got := map[string]map[string][]string{"cdn": compiled.CDN, "waf": compiled.WAF, "cloud": compiled.Cloud}
					require.ElementsMatch(t, want, got[category]["provider"])
					require.Equal(t, []string{fromURL}, got[category]["other"])
					require.Equal(t, asnFails, len(got[category]["new"]) == 0)
					for other, data := range got {
						if other != category {
							require.Empty(t, data, "no range may move to another category")
						}
					}
				})
			}
		}
	}
}

// Without a token the ASN sources are skipped, so their providers miss a source
// as well.
func TestCompile_KeepsPreviousCIDRsWithoutToken(t *testing.T) {
	oldScrapers := scraperTypeToScraperMap
	defer func() { scraperTypeToScraperMap = oldScrapers }()
	scraperTypeToScraperMap = nil

	categories := &Categories{CDN: &Category{
		CIDR: map[string][]string{"static": {"192.0.2.0/24"}},
		ASN:  map[string][]string{"asn": {"AS64496"}, "static": {}},
	}}
	previous := map[string][]string{"asn": {"198.51.100.0/24"}, "static": {"203.0.113.0/24"}}

	compiled, err := categories.Compile(&Options{Previous: &cdncheck.InputCompiled{CDN: previous}})
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"static": {"192.0.2.0/24"}, "asn": {"198.51.100.0/24"}}, compiled.CDN)
}

// A page with nothing but invalid ranges is a failed source.
func TestCompile_KeepsPreviousCIDRsOnInvalidRanges(t *testing.T) {
	oldScrapers := scraperTypeToScraperMap
	defer func() { scraperTypeToScraperMap = oldScrapers }()
	scraperTypeToScraperMap = nil

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "192.0.2.0/99")
	}))
	defer srv.Close()

	categories := &Categories{CDN: &Category{URLs: map[string][]string{"provider": {srv.URL}}}}
	previous := map[string][]string{"provider": {"198.51.100.0/24"}}

	compiled, err := categories.Compile(&Options{Previous: &cdncheck.InputCompiled{CDN: previous}})
	require.ErrorIs(t, err, errNoCidrFound)
	require.Equal(t, previous, compiled.CDN)
}

// The previous Google Cloud ranges have to be back before they are taken out of
// the CDN ones.
func TestCompile_ExcludesPreviousGoogleCloudCIDRsFromCDN(t *testing.T) {
	oldScrapers := scraperTypeToScraperMap
	defer func() { scraperTypeToScraperMap = oldScrapers }()
	scraperTypeToScraperMap = nil

	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	categories := &Categories{
		CDN:   &Category{CIDR: map[string][]string{googleProvider: {"192.0.2.0/24"}}},
		Cloud: &Category{URLs: map[string][]string{googleProvider: {srv.URL}}},
	}
	previous := &cdncheck.InputCompiled{Cloud: map[string][]string{googleProvider: {"192.0.2.0/25"}}}

	compiled, err := categories.Compile(&Options{Previous: previous})
	require.Error(t, err)
	require.Equal(t, []string{"192.0.2.128/25"}, compiled.CDN[googleProvider])
	require.Equal(t, []string{"192.0.2.0/25"}, compiled.Cloud[googleProvider])
}
