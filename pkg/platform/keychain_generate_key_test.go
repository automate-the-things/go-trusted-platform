package platform

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

func TestXKMS_GenerateKey_AlgorithmDispatch(t *testing.T) {
	kc, err := NewXKMS(slog.Default(), &XKMSConfig{
		CN:             "test-xkms",
		SoftwareConfig: &xkmssdk.SoftwareBackendConfig{},
	}, nil, xkmssdk.NewStorageMemory(), xkmssdk.NewStorageMemory(), nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, kc.Close()) })

	t.Run("ECDSA", func(t *testing.T) {
		key, err := kc.GenerateKey(context.Background(), &xkmssdk.KeyAttributes{
			CN:            "ecdsa-key",
			StoreType:     xkmssdk.StoreSoftware,
			KeyAlgorithm:  x509.ECDSA,
			KeyType:       xkmssdk.KeyTypeSigning,
			ECCAttributes: &xkmssdk.ECCAttributes{Curve: elliptic.P256()},
		})
		require.NoError(t, err)
		signer, ok := key.(crypto.Signer)
		require.True(t, ok)
		_, isECDSA := signer.Public().(*ecdsa.PublicKey)
		assert.True(t, isECDSA)
	})

	t.Run("Ed25519", func(t *testing.T) {
		key, err := kc.GenerateKey(context.Background(), &xkmssdk.KeyAttributes{
			CN:           "ed25519-key",
			StoreType:    xkmssdk.StoreSoftware,
			KeyAlgorithm: x509.Ed25519,
			KeyType:      xkmssdk.KeyTypeSigning,
		})
		require.NoError(t, err)
		signer, ok := key.(crypto.Signer)
		require.True(t, ok)
		_, isEd25519 := signer.Public().(ed25519.PublicKey)
		assert.True(t, isEd25519)
	})

	t.Run("unsupported algorithm", func(t *testing.T) {
		key, err := kc.GenerateKey(context.Background(), &xkmssdk.KeyAttributes{
			CN:           "dsa-key",
			StoreType:    xkmssdk.StoreSoftware,
			KeyAlgorithm: x509.DSA,
		})
		assert.Nil(t, key)
		var unsupported ErrUnsupportedKeyAlgorithm
		require.ErrorAs(t, err, &unsupported)
		assert.Equal(t, x509.DSA, unsupported.Algorithm)
		assert.Contains(t, err.Error(), "unsupported key algorithm")
	})
}
