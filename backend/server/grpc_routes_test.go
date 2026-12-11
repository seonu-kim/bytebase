package server

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGatewayDialTarget(t *testing.T) {
	tests := []struct {
		listenAddress string
		want          string
	}{
		{listenAddress: "", want: ":8080"},
		{listenAddress: "0.0.0.0", want: ":8080"},
		{listenAddress: "::", want: ":8080"},
		{listenAddress: "127.0.0.1", want: "127.0.0.1:8080"},
		{listenAddress: "::1", want: "[::1]:8080"},
		{listenAddress: "192.0.2.10", want: "192.0.2.10:8080"},
		{listenAddress: "2001:db8::10", want: "[2001:db8::10]:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.listenAddress, func(t *testing.T) {
			require.Equal(t, tt.want, gatewayDialTarget(tt.listenAddress, 8080))
		})
	}
}
