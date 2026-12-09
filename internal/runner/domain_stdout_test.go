package runner

import (
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startDNS answers every A query with ip and counts the queries it sees.
func startDNS(t *testing.T, ip string) (addr string, queries *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	queries = &atomic.Int64{}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		queries.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(req)
		if req.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			})
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String(), queries
}

func TestCheckDomainReportsLookupErrorAndResolvesOnce(t *testing.T) {
	// nothing listens on port 1, so the lookup fails
	runner := NewRunner(&Options{Resolvers: []string{"127.0.0.1:1"}, MaxRetries: 1})
	_, _, _, _, err := runner.checkDomain("example.test")
	require.Error(t, err, "the lookup error must reach the caller")

	addr, queries := startDNS(t, "104.16.1.1")
	runner = NewRunner(&Options{Resolvers: []string{addr}, MaxRetries: 1})
	matched, provider, itemType, ip, err := runner.checkDomain("example.test")
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "cloudflare", provider)
	require.NotEmpty(t, itemType)
	require.Equal(t, "104.16.1.1", ip)
	// one A and one AAAA query for a single resolution
	require.LessOrEqual(t, queries.Load(), int64(2), "the domain was resolved more than once")
}

func TestRunKeepsStdoutOpen(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	require.NoError(t, err)
	original := os.Stdout
	os.Stdout = file
	t.Cleanup(func() { os.Stdout = original; _ = file.Close() })

	runner := NewRunner(&Options{Inputs: []string{"104.16.1.1"}, Threads: 1, NoColor: true})
	require.NoError(t, runner.Run())
	_, err = file.WriteString("still open\n")
	require.NoError(t, err, "Run closed stdout")
}
