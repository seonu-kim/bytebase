package cmd

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateListenAddress(t *testing.T) {
	for _, address := range []string{"", "0.0.0.0", "::", "127.0.0.1", "::1", "192.0.2.10"} {
		require.NoError(t, validateListenAddress(address), address)
	}
	for _, address := range []string{"localhost", "127.0.0.1:8080", "[::1]", "192.0.2.0/24"} {
		require.Error(t, validateListenAddress(address), address)
	}
}

func TestCheckPortOnListenAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	port := l.Addr().(*net.TCPAddr).Port

	require.Error(t, checkPort("127.0.0.1", port))
}
