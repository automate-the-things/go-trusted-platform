package app

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// fromCommonKeyConfig is the test-side reverse of toCommonKeyConfig: test
// harnesses build a common.KeyConfig and hand it to a bmc.Config.
func fromCommonKeyConfig(k *common.KeyConfig) *bmc.KeyConfig {
	if k == nil {
		return nil
	}
	out := &bmc.KeyConfig{
		CN:                 k.CN,
		Debug:              k.Debug,
		Hash:               k.Hash,
		KeyAlgorithm:       k.KeyAlgorithm,
		Password:           k.Password,
		PlatformPolicy:     k.PlatformPolicy,
		SignatureAlgorithm: k.SignatureAlgorithm,
		StoreType:          k.StoreType,
		Exportable:         k.Exportable,
	}
	if k.PasswordCache != nil {
		out.PasswordCache = &bmc.PasswordCacheConfig{Enabled: k.PasswordCache.Enabled, TTL: k.PasswordCache.TTL}
	}
	if k.ECCConfig != nil {
		out.ECCConfig = &bmc.ECCConfig{Curve: k.ECCConfig.Curve}
	}
	if k.RSAConfig != nil {
		out.RSAConfig = &bmc.RSAConfig{KeySize: k.RSAConfig.KeySize}
	}
	if k.AESConfig != nil {
		out.AESConfig = &bmc.AESConfig{KeySize: k.AESConfig.KeySize, NonceSize: k.AESConfig.NonceSize}
	}
	return out
}

func TestToCommonKeyConfig(t *testing.T) {
	require.Nil(t, toCommonKeyConfig(nil))
	want := &common.KeyConfig{
		CN: "bmc", Debug: true, Hash: "SHA-256", KeyAlgorithm: "ECDSA", Password: "pw",
		PasswordCache: &common.PasswordCacheConfig{Enabled: true, TTL: 60}, PlatformPolicy: true,
		SignatureAlgorithm: "SHA256-ECDSA", StoreType: "pkcs8",
		ECCConfig: &common.ECCConfig{Curve: "P-256"}, RSAConfig: &common.RSAConfig{KeySize: 2048},
		AESConfig: &common.AESConfig{KeySize: 256, NonceSize: 12}, Exportable: true,
	}
	require.Equal(t, want, toCommonKeyConfig(fromCommonKeyConfig(want)))
	require.Equal(t, &common.KeyConfig{CN: "x"}, toCommonKeyConfig(&bmc.KeyConfig{CN: "x"}))
}

// TestBMCIdentityYAMLMatchesCommon unmarshals one BMC certificate and key
// YAML into bmc.Config and into the core's common types: converted, the bmc
// values equal the common ones field for field (#2994: YAML unchanged).
func TestBMCIdentityYAMLMatchesCommon(t *testing.T) {
	const doc = `
certificate:
  acme:
    challenge: http-01
    authz-type: dns
    authz-value: bmc.example.internal
    renew: 10
    cross-sign:
      directory: https://acme.example/directory
      challenge: http-01
  sans:
    dns: [bmc.example.internal]
    ips: [192.0.2.10]
  subject:
    cn: bmc.example.internal
    organization: Example
  valid: 90
key:
  cn: bmc
  algorithm: RSA
  hash: SHA-256
  password: secret
  signature-algorithm: SHA256-RSA
  store: pkcs8
  platform-policy: true
  exportable: true
  password-cache: {enabled: true, ttl: 30}
  rsa: {keysize: 2048}
  ecc: {curve: P-384}
  aes: {keysize: 256, nonce-size: 12}
`
	var b bmc.Config
	require.NoError(t, yaml.Unmarshal([]byte(doc), &b))
	var c struct {
		Certificate *common.Identity  `yaml:"certificate"`
		Key         *common.KeyConfig `yaml:"key"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(doc), &c))
	require.NotNil(t, c.Certificate.ACME.CrossSign)
	require.Equal(t, c.Certificate.Subject, b.Certificate.Subject)
	require.Equal(t, c.Certificate.SANS, b.Certificate.SANS)
	require.Equal(t, c.Certificate.Valid, b.Certificate.Valid)
	require.Equal(t, &common.ACMEIdentityConfig{
		Challenge:  b.Certificate.ACME.Challenge,
		AuthzType:  b.Certificate.ACME.AuthzType,
		AuthzValue: b.Certificate.ACME.AuthzValue,
		Renew:      b.Certificate.ACME.Renew,
		CrossSign:  b.Certificate.ACME.CrossSign,
	}, c.Certificate.ACME)
	require.Equal(t, c.Key, toCommonKeyConfig(b.Key))
}
