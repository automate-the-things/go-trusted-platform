package bmc

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// bmcIdentityYAML is a BMC entry's certificate and key blocks, in the keys
// the core's common.Identity and common.KeyConfig read (#2994: pkg/bmc's
// own types keep the YAML unchanged).
const bmcIdentityYAML = `
certificate:
  acme:
    challenge: dns-01
    authz-type: dns
    authz-value: bmc.example.internal
    renew: 15
  sans:
    dns:
      - bmc.example.internal
  subject:
    cn: bmc.example.internal
  valid: 30
key:
  cn: bmc
  algorithm: ECDSA
  hash: SHA-256
  store: pkcs8
  password-cache:
    enabled: true
    ttl: 60
  ecc:
    curve: P-256
`

// certKeyBlock is the shape of a bmc.Config's certificate and key blocks.
type certKeyBlock struct {
	Certificate *Identity  `yaml:"certificate,omitempty"`
	Key         *KeyConfig `yaml:"key,omitempty"`
}

func TestIdentityYAMLRoundTrip(t *testing.T) {
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte(bmcIdentityYAML), &cfg))
	require.NotNil(t, cfg.Certificate)
	require.NotNil(t, cfg.Key)
	require.Equal(t, "dns-01", cfg.Certificate.ACME.Challenge)
	require.Equal(t, "dns", cfg.Certificate.ACME.AuthzType)
	require.Equal(t, "bmc.example.internal", cfg.Certificate.ACME.AuthzValue)
	require.Equal(t, 15, cfg.Certificate.ACME.Renew)
	require.Equal(t, []string{"bmc.example.internal"}, cfg.Certificate.SANS.DNS)
	require.Equal(t, "bmc.example.internal", cfg.Certificate.Subject.CommonName)
	require.Equal(t, 30, cfg.Certificate.Valid)
	require.Equal(t, "bmc", cfg.Key.CN)
	require.Equal(t, "ECDSA", cfg.Key.KeyAlgorithm)
	require.Equal(t, "P-256", cfg.Key.ECCConfig.Curve)
	require.Equal(t, 60, cfg.Key.PasswordCache.TTL)

	// Marshalled back, the blocks carry the same keys and values.
	out, err := yaml.Marshal(certKeyBlock{Certificate: cfg.Certificate, Key: cfg.Key})
	require.NoError(t, err)
	var back, orig map[string]any
	require.NoError(t, yaml.Unmarshal(out, &back))
	require.NoError(t, yaml.Unmarshal([]byte(bmcIdentityYAML), &orig))
	require.Equal(t, orig["key"], back["key"])
	backCert := back["certificate"].(map[string]any)
	origCert := orig["certificate"].(map[string]any)
	for _, k := range []string{"acme", "valid"} {
		require.Equal(t, origCert[k], backCert[k], k)
	}
	require.Equal(t, "bmc.example.internal", backCert["subject"].(map[string]any)["cn"])
	require.Equal(t, []any{"bmc.example.internal"}, backCert["sans"].(map[string]any)["dns"])
}
