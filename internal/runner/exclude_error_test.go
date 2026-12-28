package runner

import (
	"bytes"
	"testing"

	"github.com/logrusorgru/aurora"
	"github.com/projectdiscovery/cdncheck"
)

func TestExcludeModeSkipsLookupErrors(t *testing.T) {
	client, err := cdncheck.NewWithOpts(1, []string{"127.0.0.1:1"})
	if err != nil {
		t.Fatalf("NewWithOpts: %v", err)
	}
	au := aurora.NewAurora(false)
	var buf bytes.Buffer
	r := &Runner{
		options: &Options{
			Exclude:    true,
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
		t.Fatalf("expected errored lookup to be skipped in exclude mode, got %+v", got)
	}
}
