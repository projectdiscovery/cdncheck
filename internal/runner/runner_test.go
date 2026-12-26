package runner

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunWithThreadsReturnsEveryInput(t *testing.T) {
	inputs := []string{
		"192.0.2.1",
		"192.0.2.2",
		"192.0.2.3",
		"192.0.2.4",
		"198.51.100.1",
		"198.51.100.2",
		"203.0.113.1",
		"203.0.113.2",
	}

	var mu sync.Mutex
	got := map[string]int{}
	runner := NewRunner(&Options{
		Inputs:  inputs,
		Threads: 4,
		Exclude: true,
		OnResult: func(result Output) {
			mu.Lock()
			got[result.Input]++
			mu.Unlock()
		},
	})

	require.NoError(t, runner.Run())
	require.Len(t, got, len(inputs))
	for _, input := range inputs {
		require.Equal(t, 1, got[input])
	}
}

func TestProviderFiltersIgnoreCase(t *testing.T) {
	waf := Output{itemType: "waf", WafName: "cloudflare"}
	cdn := Output{itemType: "cdn", CdnName: "fastly"}
	cloud := Output{itemType: "cloud", CloudName: "aws"}

	require.True(t, matchIP(&Options{MatchWaf: []string{"Cloudflare"}}, waf))
	require.True(t, matchIP(&Options{MatchCdn: []string{"FASTLY"}}, cdn))
	require.True(t, matchIP(&Options{MatchCloud: []string{" AWS "}}, cloud))
	require.False(t, matchIP(&Options{MatchWaf: []string{"incapsula"}}, waf))

	require.True(t, filterIP(&Options{FilterWaf: []string{"Cloudflare"}}, waf))
	require.True(t, filterIP(&Options{FilterCdn: []string{"FASTLY"}}, cdn))
	require.True(t, filterIP(&Options{FilterCloud: []string{"Aws"}}, cloud))
	require.False(t, filterIP(&Options{FilterWaf: []string{"incapsula"}}, waf))
}

func TestRunKeepsInputAsGiven(t *testing.T) {
	inputs := map[string]string{
		"192.0.2.1:443":           "192.0.2.1",
		"[2001:db8::1]:443":       "2001:db8::1",
		"https://192.0.2.2/a?b=c": "192.0.2.2",
		"http://192.0.2.3:8080/":  "192.0.2.3",
		"192.0.2.4":               "192.0.2.4",
		"  192.0.2.5:80 ":         "192.0.2.5",
	}
	list := make([]string, 0, len(inputs))
	for in := range inputs {
		list = append(list, in)
	}

	var mu sync.Mutex
	got := map[string]string{}
	runner := NewRunner(&Options{
		Inputs:  append(list, "   "),
		Threads: 2,
		Exclude: true,
		OnResult: func(result Output) {
			mu.Lock()
			got[result.Input] = result.IP
			mu.Unlock()
		},
	})

	require.NoError(t, runner.Run())
	require.Len(t, got, len(inputs))
	for in, ip := range inputs {
		gotIP, ok := got[strings.TrimSpace(in)]
		require.True(t, ok, "input %q", in)
		require.Equal(t, ip, gotIP, "input %q", in)
	}
}

func TestNormalizeInput(t *testing.T) {
	tests := map[string]string{
		"1.1.1.1":                    "1.1.1.1",
		"  1.1.1.1\t":                "1.1.1.1",
		"1.1.1.1:443":                "1.1.1.1",
		"2606:4700::1111":            "2606:4700::1111",
		"[2606:4700::1111]":          "2606:4700::1111",
		"[2606:4700::1111]:443":      "2606:4700::1111",
		"example.com":                "example.com",
		" example.com ":              "example.com",
		"example.com:8080":           "example.com",
		"https://example.com/a?b=c":  "example.com",
		"http://user@example.com:80": "example.com",
		"example.com/a":              "example.com",
		"example.com:8080/a?b=c":     "example.com",
		"example.com?b=c#d":          "example.com",
		"1.1.1.1/a":                  "1.1.1.1",
		"1.1.1.1:443/a":              "1.1.1.1",
		"[2606:4700::1111]:443/a":    "2606:4700::1111",
		"//cdn.example.com/lib.js":   "cdn.example.com",
		"example.com/a?u=https://x":  "example.com",
		"example.com?u=http://y":     "example.com",
		"1.1.1.0/33":                 "1.1.1.0/33",
		"2606:4700::/129":            "2606:4700::/129",
		"1.1.1.0/24":                 "1.1.1.0/24",
		" 2606:4700::/120 ":          "2606:4700::/120",
		"   ":                        "",
	}
	for in, want := range tests {
		require.Equal(t, want, normalizeInput(in), "input %q", in)
	}
}

func TestOutputFileHasNoColorCodes(t *testing.T) {
	// Run closes every writer it was given, os.Stdout included
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = devNull
	t.Cleanup(func() { os.Stdout = stdout })

	output := filepath.Join(t.TempDir(), "out.txt")
	runner := NewRunner(&Options{
		Inputs:   []string{"173.245.48.1"},
		Threads:  1,
		Response: true,
		Output:   output,
	})

	require.NoError(t, runner.Run())
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "173.245.48.1 [waf] [cloudflare]\n", string(data))
}
