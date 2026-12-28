package runner

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/logrusorgru/aurora"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
)

type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *logCapture) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, string(data))
}

func TestExcludeModeSkipsLookupErrors(t *testing.T) {
	tests := []struct {
		name     string
		exclude  bool
		verbose  bool
		warnings int
	}{
		{name: "exclude", exclude: true, warnings: 1},
		{name: "exclude verbose", exclude: true, verbose: true, warnings: 1},
		{name: "no exclude", warnings: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := &logCapture{}
			gologger.DefaultLogger.SetWriter(logs)
			gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
			if tt.verbose {
				gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
			}
			t.Cleanup(func() {
				gologger.DefaultLogger.SetWriter(writer.NewCLI())
				gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
			})

			client, err := cdncheck.NewWithOpts(1, []string{"127.0.0.1:1"})
			if err != nil {
				t.Fatalf("NewWithOpts: %v", err)
			}
			au := aurora.NewAurora(false)
			var buf bytes.Buffer
			r := &Runner{
				options: &Options{
					Exclude:    tt.exclude,
					Verbose:    tt.verbose,
					MaxRetries: 1,
					Resolvers:  []string{"127.0.0.1:1"},
					Threads:    1,
				},
				cdnclient: client,
				aurora:    &au,
			}
			if err := r.SetWriter(&buf); err != nil {
				t.Fatalf("SetWriter: %v", err)
			}
			out := make(chan Output, 1)
			r.processInputItemSingle("nonexistent.invalid", out)
			close(out)
			var got []Output
			for item := range out {
				got = append(got, item)
			}
			if len(got) != 0 {
				t.Fatalf("expected errored lookup to be skipped, got %+v", got)
			}

			var warnings int
			for _, line := range logs.lines {
				if strings.Contains(line, "WRN") && strings.Contains(line, "nonexistent.invalid") {
					warnings++
				}
			}
			if warnings != tt.warnings {
				t.Fatalf("expected %d warning for the skipped host, got %d in %q", tt.warnings, warnings, logs.lines)
			}
		})
	}
}
