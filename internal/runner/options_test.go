package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolverFlagAcceptsFileAndList(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(file, []byte("# internal\n192.0.2.1\n\n192.0.2.2:5353\n"), 0o600))

	args := os.Args
	t.Cleanup(func() { os.Args = args })

	for value, want := range map[string][]string{
		file:                      {"192.0.2.1", "192.0.2.2:5353"},
		"192.0.2.1, 192.0.2.2":    {"192.0.2.1", "192.0.2.2"},
		"doh:https://192.0.2.1/Q": {"doh:https://192.0.2.1/Q"},
	} {
		os.Args = []string{"cdncheck", "-duc", "-r", value}
		options, err := readFlags()
		require.NoError(t, err)
		require.Equal(t, want, []string(options.Resolvers))
	}
}
