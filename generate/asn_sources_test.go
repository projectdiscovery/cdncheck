package generate

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// roundTripFunc adapts a function to http.RoundTripper, so an ASN source can be
// exercised without leaving the process.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ipinfoASNClient answers every request with a fixed ipinfo ASN response and
// records the paths that were requested.
func ipinfoASNClient(seen *[]string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = append(*seen, r.URL.Path)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"asn":"AS13335","prefixes":[{"netblock":"1.1.1.0/24"}],"prefixes6":[{"netblock":"2606:4700::/32"}]}`)),
			Request:    r,
		}, nil
	})}
}

func TestASNFormsMatchBetweenSources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255"}]`))
	}))
	defer srv.Close()

	oldURL := asnmapURL
	asnmapURL = srv.URL
	defer func() { asnmapURL = oldURL }()

	for _, form := range []string{"AS13335", "as13335", "13335", " AS13335 "} {
		fromASNMap, err := getASNMapASN(srv.Client(), "test-pdcp-key", form)
		if err != nil {
			t.Fatalf("asnmap rejected %q: %v", form, err)
		}
		if len(fromASNMap) != 1 || fromASNMap[0] != "1.1.1.0/24" {
			t.Fatalf("asnmap cidrs for %q = %v, want [1.1.1.0/24]", form, fromASNMap)
		}

		var seen []string
		fromIPInfo, err := getIpInfoASN(ipinfoASNClient(&seen), "test-token", form)
		if err != nil {
			t.Fatalf("ipinfo rejected %q: %v", form, err)
		}
		want := []string{"1.1.1.0/24", "2606:4700::/32"}
		if !equalStrings(fromIPInfo, want) {
			t.Fatalf("ipinfo cidrs for %q = %v, want %v", form, fromIPInfo, want)
		}
		if len(seen) != 1 || seen[0] != "/AS13335" {
			t.Fatalf("ipinfo requested %v for %q, want [/AS13335]", seen, form)
		}
	}
}

// The ipinfo source must use the configured http client the way the asnmap
// source already does: a client that never leaves the process has to see the
// request, and a provider file entry in any accepted form has to resolve.
func TestFetchInputItem_IPInfoUsesConfiguredHTTPClient(t *testing.T) {
	var seen []string
	cat := &Category{ASN: map[string][]string{"cloudflare": {"as13335"}}}
	data := map[string][]string{}
	opts := &Options{
		IPInfoToken: "test-token",
		HTTPClient:  ipinfoASNClient(&seen),
	}
	if _, err := cat.fetchInputItem(opts, data); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"1.1.1.0/24", "2606:4700::/32"}
	if !equalStrings(data["cloudflare"], want) {
		t.Fatalf("ipinfo cidrs = %v, want %v", data["cloudflare"], want)
	}
	if len(seen) != 1 || seen[0] != "/AS13335" {
		t.Fatalf("the configured client saw %v, want [/AS13335]", seen)
	}
}
