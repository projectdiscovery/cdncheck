package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunReturnsStdinReadError(t *testing.T) {
	input := filepath.Join(t.TempDir(), "stdin")
	require.NoError(t, os.WriteFile(input, []byte(strings.Repeat("a", 70*1024)+"\n"), 0o600))
	file, err := os.Open(input)
	require.NoError(t, err)

	original := os.Stdin
	os.Stdin = file
	t.Cleanup(func() {
		os.Stdin = original
		_ = file.Close()
	})

	runner := NewRunner(&Options{HasStdin: true, Threads: 1, Exclude: true})
	err = runner.Run()
	require.ErrorContains(t, err, "token too long")
}
