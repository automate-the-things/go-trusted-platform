package app

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

// rootCA reports a trusted root, or the error it is told to report.
type rootCA struct {
	quicbaasca.CACertificateAuthority
	root    *x509.Certificate
	rootErr error
}

func (c *rootCA) TrustedRoot() (*x509.Certificate, error) { return c.root, c.rootErr }

func TestCoverage964d_SecureBootCurve(t *testing.T) {
	cases := map[string]struct {
		curve     elliptic.Curve
		algorithm string
	}{
		"":           {elliptic.P256(), "ECDSA-P256"},
		"prime256v1": {elliptic.P256(), "ECDSA-P256"},
		"p384":       {elliptic.P384(), "ECDSA-P384"},
		"SECP521R1":  {elliptic.P521(), "ECDSA-P521"},
	}
	for name, tc := range cases {
		ref := &installer.SecureBootKeyRef{KeyConfig: common.KeyConfig{ECCConfig: &common.ECCConfig{Curve: name}}}
		curve, algorithm, err := secureBootCurve(ref)
		require.NoError(t, err, name)
		assert.Equal(t, tc.curve, curve, name)
		assert.Equal(t, tc.algorithm, algorithm, name)
	}

	curve, algorithm, err := secureBootCurve(&installer.SecureBootKeyRef{})
	require.NoError(t, err)
	assert.Equal(t, elliptic.P256(), curve, "no ecc section defaults to P-256")
	assert.Equal(t, "ECDSA-P256", algorithm)

	ref := &installer.SecureBootKeyRef{KeyConfig: common.KeyConfig{ECCConfig: &common.ECCConfig{Curve: "brainpool"}}}
	curve, algorithm, err = secureBootCurve(ref)
	var msg *MessageError
	require.ErrorAs(t, err, &msg)
	assert.Equal(t, "unsupported secure boot ECC curve: BRAINPOOL", msg.Msg)
	assert.Nil(t, curve)
	assert.Empty(t, algorithm)
}
