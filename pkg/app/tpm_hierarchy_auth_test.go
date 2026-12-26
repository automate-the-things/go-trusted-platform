package app

import (
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/internal/secretvalue"
)

// unreadableSecret is a configured value whose enclave is already destroyed.
func unreadableSecret(t *testing.T) *secretvalue.SecretValue {
	t.Helper()
	original := literalSecret("owner-s3cret")
	unreadable := *original
	original.Clear()
	return &unreadable
}

// TestOwnerAuthUnset: only an owner hierarchy with no auth configured takes
// the TPM default auth; one that cannot be read stops with an error.
func TestOwnerAuthUnset(t *testing.T) {
	for name, tc := range map[string]struct {
		ssrk *xkmssdk.SRKConfig
		want bool
	}{
		"no SSRK":        {nil, true},
		"no auth":        {&xkmssdk.SRKConfig{}, true},
		"resolved auth":  {&xkmssdk.SRKConfig{HierarchyAuth: literalSecret("owner")}, false},
		"never resolved": {&xkmssdk.SRKConfig{HierarchyAuth: &secretvalue.SecretValue{Raw: "owner"}}, false},
	} {
		unset, err := ownerAuthUnset(tc.ssrk)
		require.NoError(t, err, name)
		require.Equal(t, tc.want, unset, name)
	}

	unset, err := ownerAuthUnset(&xkmssdk.SRKConfig{HierarchyAuth: unreadableSecret(t)})
	require.Error(t, err)
	require.False(t, unset)
	require.NotContains(t, err.Error(), "owner-s3cret")
}

// TestEndorsementAuth: the configured auth wins, the EK attributes' auth is
// used only when none is configured, and an unreadable one is an error.
func TestEndorsementAuth(t *testing.T) {
	fromAttrs, err := xkmssdk.NewPassword([]byte("attrs"))
	require.NoError(t, err)
	attrs := &xkmssdk.KeyAttributes{TPMAttributes: &xkmssdk.TPMAttributes{HierarchyAuth: fromAttrs}}

	auth, err := endorsementAuth(literalSecret("configured"), attrs)
	require.NoError(t, err)
	require.Equal(t, "configured", string(auth))

	auth, err = endorsementAuth(&secretvalue.SecretValue{Raw: "raw"}, attrs)
	require.NoError(t, err)
	require.Equal(t, "raw", string(auth))

	auth, err = endorsementAuth(nil, attrs)
	require.NoError(t, err)
	require.Equal(t, "attrs", string(auth))

	auth, err = endorsementAuth(nil, nil)
	require.NoError(t, err)
	require.Empty(t, auth)

	auth, err = endorsementAuth(unreadableSecret(t), attrs)
	require.Error(t, err)
	require.Nil(t, auth)
	require.NotContains(t, err.Error(), "owner-s3cret")
}
