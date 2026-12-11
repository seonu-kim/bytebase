package cmd

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBaseProfileTurnsOnSQLReviewV2OnlyForCloud(t *testing.T) {
	originalFlags := flags
	t.Cleanup(func() { flags = originalFlags })

	flags.saas = false
	require.False(t, getBaseProfile(t.TempDir()).SQLReviewV2, "a self-hosted release build keeps V1")

	flags.saas = true
	require.True(t, getBaseProfile(t.TempDir()).SQLReviewV2)
}

func TestResolveProfileParsesTrustedProxies(t *testing.T) {
	originalFlags := flags
	t.Cleanup(func() { flags = originalFlags })
	flags.dataDir = t.TempDir()

	flags.trustedProxies = nil
	profile, err := resolveProfile()
	require.NoError(t, err)
	require.Empty(t, profile.TrustedProxies)

	flags.trustedProxies = []string{"10.0.0.0/8", "192.0.2.10"}
	profile, err = resolveProfile()
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.10/32")}, profile.TrustedProxies)

	flags.trustedProxies = []string{"proxy.example.com"}
	_, err = resolveProfile()
	require.ErrorContains(t, err, "--trusted-proxies")
}
