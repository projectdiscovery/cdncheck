package cdncheck

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The provider list in the -mcdn/-mcloud/-mwaf/-fcdn/-fcloud/-fwaf help text
// comes from mapKeys, so its order must not depend on map iteration: the same
// command printed the providers in a different order on every run, and the
// exported Default*Providers strings changed with it.
func TestMapKeysSorted(t *testing.T) {
	for name, ranges := range map[string]map[string][]string{
		"cdn":   generatedData.CDN,
		"waf":   generatedData.WAF,
		"cloud": generatedData.Cloud,
	} {
		keys := make([]string, 0, len(ranges))
		for provider := range ranges {
			keys = append(keys, provider)
		}
		sort.Strings(keys)
		want := strings.Join(keys, ", ")
		for i := 0; i < 50; i++ {
			require.Equal(t, want, mapKeys(ranges), "%s providers on run %d", name, i)
		}
	}

	// a fixed table, so the assertion does not depend on the generated dataset
	small := map[string][]string{"zeta": {"10.0.0.0/8"}, "alpha": {"10.0.0.0/8"}, "mike": nil, "bravo": nil}
	for i := 0; i < 50; i++ {
		require.Equal(t, "alpha, bravo, mike, zeta", mapKeys(small), "run %d", i)
	}
}
