package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The help text of -resolver promises "file or comma separated", so a file
// name must be read as a list of resolvers.
func TestResolverFlagReadsFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	file := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(file, []byte("192.0.2.1:53\n192.0.2.2:53\n"), 0o600))

	originalArgs := os.Args
	os.Args = []string{"cdncheck", "-duc", "-silent", "-r", file}
	t.Cleanup(func() { os.Args = originalArgs })

	opts, err := readFlags()
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.1:53", "192.0.2.2:53"}, []string(opts.Resolvers))
}
