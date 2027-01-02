package app

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errSecretBackendDown is a secret store failure that is not "not found".
type errSecretBackendDown struct{}

func (errSecretBackendDown) Error() string { return "kms backend unavailable" }

// scriptedSecretStore fails the nth read of a path, so a test can fail the
// existence check or the later content read independently.
type scriptedSecretStore struct {
	*fakeSecretStore
	failAt map[string]int
	reads  map[string]int
}

func (s *scriptedSecretStore) GetSecret(ctx context.Context, req *baasservice.GetSecretRequest) (*baasservice.GetSecretResponse, error) {
	s.reads[req.SecretID]++
	if s.failAt[req.SecretID] == s.reads[req.SecretID] {
		return nil, errSecretBackendDown{}
	}
	return s.fakeSecretStore.GetSecret(ctx, req)
}

func TestCoverage964c_NTSPairHealthy(t *testing.T) {
	const keyPath, certPath = "nts/key", "nts/cert"
	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	key := newKey()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pemOf("PRIVATE KEY", keyDER)
	certPEM := pemOf("CERTIFICATE", issueTestCert(t, 1, "nts", false, key.Public(), nil, key).Raw)
	other := newKey()
	otherCertPEM := pemOf("CERTIFICATE", issueTestCert(t, 2, "other", false, other.Public(), nil, other).Raw)
	type pairCase struct {
		key, cert []byte
		failAt    map[string]int
		healthy   bool
		failedOn  string
	}
	cases := map[string]pairCase{
		"matching pair":             {key: keyPEM, cert: certPEM, healthy: true},
		"key absent":                {cert: certPEM},
		"certificate absent":        {key: keyPEM},
		"key existence unknown":     {key: keyPEM, cert: certPEM, failAt: map[string]int{keyPath: 1}, failedOn: keyPath},
		"cert existence unknown":    {key: keyPEM, cert: certPEM, failAt: map[string]int{certPath: 1}, failedOn: certPath},
		"key unreadable":            {key: keyPEM, cert: certPEM, failAt: map[string]int{keyPath: 2}},
		"certificate unreadable":    {key: keyPEM, cert: certPEM, failAt: map[string]int{certPath: 2}},
		"key is not PEM":            {key: []byte("raw"), cert: certPEM},
		"key is not PKCS#8":         {key: pemOf("PRIVATE KEY", []byte{1, 2, 3}), cert: certPEM},
		"certificate is not PEM":    {key: keyPEM, cert: []byte("raw")},
		"certificate is not DER":    {key: keyPEM, cert: pemOf("CERTIFICATE", []byte{1, 2, 3})},
		"certificate is for a peer": {key: keyPEM, cert: otherCertPEM},
	}
	// The one PKCS#8 key that is not a crypto.Signer is X25519, which
	// FIPS 140-only mode neither generates nor parses: the case runs only
	// outside FIPS mode.
	if !fips140.Enabled() {
		x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		x25519DER, err := x509.MarshalPKCS8PrivateKey(x25519)
		require.NoError(t, err)
		cases["key cannot sign"] = pairCase{key: pemOf("PRIVATE KEY", x25519DER), cert: certPEM}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := &scriptedSecretStore{fakeSecretStore: newFakeSecretStore(), failAt: tc.failAt, reads: map[string]int{}}
			if tc.key != nil {
				store.data[keyPath] = tc.key
			}
			if tc.cert != nil {
				store.data[certPath] = tc.cert
			}

			healthy, err := ntsPairHealthy(context.Background(), store, keyPath, certPath)
			assert.Equal(t, tc.healthy, healthy)
			if tc.failAt == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errSecretBackendDown{})
			if tc.failedOn != "" {
				var existence *ErrSecureBootExistenceCheck
				require.ErrorAs(t, err, &existence)
				assert.Equal(t, tc.failedOn, existence.Path)
			}
		})
	}
}
