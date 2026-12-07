package cdncheck

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCheckSuffixConcurrentClients checks that the first CheckSuffix call of
// a new client does not disturb lookups that another client is running.
func TestCheckSuffixConcurrentClients(t *testing.T) {
	warm := New()
	matched, _, _, err := warm.CheckSuffix("test.cloudfront.net")
	require.NoError(t, err)
	require.True(t, matched)

	var wg sync.WaitGroup
	misses := make(chan string, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			if matched, _, _, _ := warm.CheckSuffix("test.cloudfront.net"); !matched {
				select {
				case misses <- "test.cloudfront.net":
				default:
				}
				return
			}
		}
	}()
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _ = New().CheckSuffix("app.f5edge.com")
		}()
	}
	wg.Wait()
	close(misses)
	for fqdn := range misses {
		t.Fatalf("%s was not matched while another client was initialising", fqdn)
	}
}
