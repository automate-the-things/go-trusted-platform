package app

import (
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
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

func TestToCommonIdentity(t *testing.T) {
	require.Nil(t, toCommonIdentity(nil))
	in := &bmc.Identity{
		ACME: &bmc.ACMEConfig{
			Challenge: "dns-01", AuthzType: "dns", AuthzValue: "bmc.example", Renew: 15,
			CrossSign: &trustedca.ACMECrossSignConfig{DirectoryURL: "https://acme.example/directory"},
		},
		SANS:    &trustedca.CASubjectAlternativeNames{DNS: []string{"bmc.example"}},
		Subject: trustedca.CASubject{CommonName: "bmc.example"},
		Valid:   30,
	}
	require.Equal(t, &common.Identity{
		ACME: &common.ACMEIdentityConfig{
			Challenge: "dns-01", AuthzType: "dns", AuthzValue: "bmc.example", Renew: 15,
			CrossSign: in.ACME.CrossSign,
		},
		SANS:    in.SANS,
		Subject: in.Subject,
		Valid:   30,
	}, toCommonIdentity(in))
	require.Equal(t, &common.Identity{Valid: 1}, toCommonIdentity(&bmc.Identity{Valid: 1}))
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
	require.Equal(t, c.Certificate, toCommonIdentity(b.Certificate))
	require.Equal(t, c.Key, toCommonKeyConfig(b.Key))
}
