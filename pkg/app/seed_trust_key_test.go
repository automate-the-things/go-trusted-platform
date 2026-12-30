package app

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

// TestInstallerConfigCarriesSeedTrustKey takes the key file from a
// configuration document through App to the installer, and from an installer
// configuration through App and back. The document is written from
// installer.Config, so the two types' YAML keys cannot drift apart.
func TestInstallerConfigCarriesSeedTrustKey(t *testing.T) {
	const path = "/etc/platform/seed-trust.pem"
	document, err := yaml.Marshal(&installer.Config{SeedTrustKey: path})
	require.NoError(t, err)
	require.Contains(t, string(document), "seed-trust-key: "+path)

	var loaded App
	require.NoError(t, yaml.Unmarshal(document, &loaded))
	cfg, err := loaded.GetInstallerConfig()
	require.NoError(t, err)
	require.Equal(t, path, cfg.SeedTrustKey)

	var set App
	set.SetInstallerConfig(cfg)
	back, err := set.GetInstallerConfig()
	require.NoError(t, err)
	require.Equal(t, path, back.SeedTrustKey)
}
