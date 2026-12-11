package audit

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveCallerIPWithoutTrustedProxies(t *testing.T) {
	tests := []struct {
		name     string
		realIP   string
		forwards []string
		peer     string
		want     string
	}{
		{name: "X-Real-IP wins", realIP: "203.0.113.7", forwards: []string{"198.51.100.9"}, peer: "192.0.2.1:4444", want: "203.0.113.7"},
		{name: "X-Forwarded-For is next, as sent", forwards: []string{"198.51.100.9, 192.0.2.2"}, peer: "192.0.2.1:4444", want: "198.51.100.9, 192.0.2.2"},
		{name: "peer address without its port", peer: "192.0.2.1:4444", want: "192.0.2.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ResolveCallerIP(forwardingHeader(tt.realIP, tt.forwards...), tt.peer, nil))
		})
	}
}

func TestResolveCallerIPWithTrustedProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:aaaa::/48")}
	tests := []struct {
		name     string
		realIP   string
		forwards []string
		peer     string
		want     string
	}{
		{name: "untrusted peer cannot claim X-Real-IP", realIP: "198.51.100.9", peer: "203.0.113.5:4444", want: "203.0.113.5"},
		{name: "untrusted peer cannot claim X-Forwarded-For", forwards: []string{"198.51.100.9"}, peer: "203.0.113.5:4444", want: "203.0.113.5"},
		{name: "trusted peer forwards the client", forwards: []string{"198.51.100.9"}, peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "entries a client prepended are skipped", forwards: []string{"192.0.2.66, 198.51.100.9, 10.0.0.3"}, peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "hops across header lines", forwards: []string{"192.0.2.66", "198.51.100.9", "10.0.0.3"}, peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "every hop trusted keeps the first", forwards: []string{"10.0.0.4, 10.0.0.3"}, peer: "10.0.0.2:4444", want: "10.0.0.4"},
		{name: "X-Forwarded-For wins over X-Real-IP", realIP: "192.0.2.66", forwards: []string{"198.51.100.9"}, peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "X-Real-IP without X-Forwarded-For", realIP: "198.51.100.9", peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "hop with a port", forwards: []string{"198.51.100.9:51000"}, peer: "10.0.0.2:4444", want: "198.51.100.9"},
		{name: "IPv6 hop with a port", forwards: []string{"[2001:db8::9]:51000"}, peer: "10.0.0.2:4444", want: "2001:db8::9"},
		{name: "unusable X-Forwarded-For falls back to the peer", realIP: "198.51.100.9", forwards: []string{"unknown"}, peer: "10.0.0.2:4444", want: "10.0.0.2"},
		{name: "invalid X-Real-IP falls back to the peer", realIP: "not-an-ip", peer: "10.0.0.2:4444", want: "10.0.0.2"},
		{name: "trusted peer without headers", peer: "10.0.0.2:4444", want: "10.0.0.2"},
		{name: "trusted IPv6 peer", forwards: []string{"198.51.100.9"}, peer: "[2001:db8:aaaa::2]:4444", want: "198.51.100.9"},
		{name: "IPv4-mapped trusted peer", forwards: []string{"198.51.100.9"}, peer: "[::ffff:10.0.0.2]:4444", want: "198.51.100.9"},
		{name: "unparsable peer is not trusted", realIP: "198.51.100.9", peer: "not-an-address", want: "not-an-address"},
		// The REST gateway reaches the gRPC handlers over loopback and appends
		// the peer it saw, so the gateway hop never hides a direct client.
		{name: "REST gateway hop behind a trusted proxy", forwards: []string{"198.51.100.9, 10.0.0.2"}, peer: "127.0.0.1:50000", want: "198.51.100.9"},
		{name: "REST gateway hop for a direct client", forwards: []string{"192.0.2.66, 203.0.113.5"}, peer: "127.0.0.1:50000", want: "203.0.113.5"},
		{name: "IPv6 loopback peer", forwards: []string{"198.51.100.9"}, peer: "[::1]:50000", want: "198.51.100.9"},
		// An in-process request carries the caller IP the server resolved.
		{name: "in-process request", realIP: "198.51.100.9", peer: "", want: "198.51.100.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ResolveCallerIP(forwardingHeader(tt.realIP, tt.forwards...), tt.peer, trusted))
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	prefixes, err := ParseTrustedProxies([]string{"10.0.0.0/8", " 192.0.2.10 ", "2001:db8::/32", "::ffff:198.51.100.1", "203.0.113.77/24", ""})
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("198.51.100.1/32"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}, prefixes)

	prefixes, err = ParseTrustedProxies(nil)
	require.NoError(t, err)
	require.Empty(t, prefixes)

	for _, value := range []string{"proxy.example.com", "10.0.0.0/33", "10.0.0.1:8080"} {
		_, err := ParseTrustedProxies([]string{value})
		require.Error(t, err, value)
	}
}

func forwardingHeader(realIP string, forwards ...string) http.Header {
	header := http.Header{}
	if realIP != "" {
		header.Set(HeaderRealIP, realIP)
	}
	for _, value := range forwards {
		header.Add(headerForwardedFor, value)
	}
	return header
}
