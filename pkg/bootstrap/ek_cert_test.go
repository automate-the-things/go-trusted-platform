// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package bootstrap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// testEKCertPEM returns a self-signed PEM certificate standing in for a TPM
// EK certificate, with the given serial number.
func testEKCertPEM(t *testing.T, serial int64) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test EK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestNodeConfig_EKCertAndFile_Exclusive(t *testing.T) {
	ek := testEKCertPEM(t, 1001)

	inline := minimalConfig()
	inline.Nodes[0].EKCert = ek
	require.NoError(t, inline.ValidateDefinition())

	file := minimalConfig()
	file.Nodes[0].EKCertFile = "/etc/ek/cp1.pem"
	require.NoError(t, file.ValidateDefinition())

	both := minimalConfig()
	both.Nodes[0].EKCert = ek
	both.Nodes[0].EKCertFile = "/etc/ek/cp1.pem"
	var conflict ErrEKCertConflict
	require.ErrorAs(t, both.ValidateDefinition(), &conflict)
	assert.Equal(t, "cp1", conflict.Hostname)
}

func TestNodeConfig_EKCertNotPEM_Refused(t *testing.T) {
	cfg := minimalConfig()
	cfg.Nodes[0].EKCert = "not a certificate"
	var invalid ErrInvalidEKCert
	require.ErrorAs(t, cfg.ValidateDefinition(), &invalid)
	assert.Equal(t, "cp1", invalid.Hostname)
}

func TestLoadBootstrapConfig_EKCertKeys(t *testing.T) {
	dir := t.TempDir()
	ek := testEKCertPEM(t, 2002)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ek"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ek", "w2.pem"), []byte(ek), 0o600))

	inlineEK := testEKCertPEM(t, 2003)
	doc := "nodes:\n" +
		"  - hostname: w1\n    role: worker\n    ek_cert: |\n" + indent(inlineEK, "      ") +
		"  - hostname: w2\n    role: worker\n    ek_cert_file: ek/w2.pem\n"
	path := filepath.Join(dir, "bootstrap.yaml")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))

	cfg, err := LoadBootstrapConfig(path)
	require.NoError(t, err)
	require.Len(t, cfg.Nodes, 2)

	assert.Equal(t, inlineEK, cfg.Nodes[0].EKCert)
	got, err := cfg.Nodes[0].ResolveEKCert()
	require.NoError(t, err)
	assert.Equal(t, inlineEK, got)

	// The file is named relative to bootstrap.yaml and read on demand.
	assert.Equal(t, filepath.Join(dir, "ek", "w2.pem"), cfg.Nodes[1].EKCertFile)
	got, err = cfg.Nodes[1].ResolveEKCert()
	require.NoError(t, err)
	assert.Equal(t, ek, got)
}

func TestNodeConfig_ResolveEKCert_FileMissing(t *testing.T) {
	n := NodeConfig{Hostname: "w1", EKCertFile: filepath.Join(t.TempDir(), "absent.pem")}
	_, err := n.ResolveEKCert()
	var notFound ErrConfigFileNotFound
	require.ErrorAs(t, err, &notFound)
}

func indent(s, prefix string) string {
	out := ""
	for _, line := range splitLines(s) {
		out += prefix + line + "\n"
	}
	return out
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func ekDiscoveryOptions(client *bmc.MockClient) DiscoveryOptions {
	return DiscoveryOptions{
		TLSProvider:   refusingTLSProvider{},
		ClientFactory: &bmc.MockClientFactory{Client: client},
		discoverMACs: func(context.Context, *bmc.Config, *slog.Logger) ([]string, error) {
			return []string{"aa:bb:cc:dd:01:01"}, nil
		},
	}
}

func TestDiscoverNodes_EKFromConfigThenBMC(t *testing.T) {
	configEK := testEKCertPEM(t, 3001)
	bmcEK := testEKCertPEM(t, 3002)

	// The node's config wins over the BMC: the operator named it.
	withConfig := backfillTestNode()
	withConfig.EKCert = configEK
	client := &bmc.MockClient{EKCertPEM: []byte(bmcEK)}
	discovered, err := DiscoverNodes(context.Background(), []NodeConfig{withConfig}, orchTestLogger(), ekDiscoveryOptions(client))
	require.NoError(t, err)
	ek := discovered[0].DiscoveredEK
	require.NotNil(t, ek)
	assert.Equal(t, configEK, ek.CertPEM)
	assert.Equal(t, EKSourceConfig, ek.Source)
	assert.Equal(t, "3001", ek.Serial)
	assert.Zero(t, client.EKCertificateCalls(), "the BMC is not asked when the config names the EK")

	// Without one in the config, the BMC's is taken.
	client = &bmc.MockClient{EKCertPEM: []byte(bmcEK)}
	discovered, err = DiscoverNodes(context.Background(), []NodeConfig{backfillTestNode()}, orchTestLogger(), ekDiscoveryOptions(client))
	require.NoError(t, err)
	ek = discovered[0].DiscoveredEK
	require.NotNil(t, ek)
	assert.Equal(t, bmcEK, ek.CertPEM)
	assert.Equal(t, EKSourceBMC, ek.Source)
	assert.Equal(t, "3002", ek.Serial)

	// The seed is unchanged until the seeder route is gated: EKCert, which
	// the seeder sends, stays empty.
	assert.Empty(t, discovered[0].EKCert)
}

func TestDiscoverNodes_BMCWithoutEK_LeavesEmpty(t *testing.T) {
	client := &bmc.MockClient{EKCertificateErr: bmc.ErrEKNotExposed{Protocol: "redfish"}}
	discovered, err := DiscoverNodes(context.Background(), []NodeConfig{backfillTestNode()}, orchTestLogger(), ekDiscoveryOptions(client))
	require.NoError(t, err)
	assert.Nil(t, discovered[0].DiscoveredEK)
	assert.Equal(t, int64(1), client.EKCertificateCalls())

	// A BMC that returns something that is not a certificate is not an EK.
	client = &bmc.MockClient{EKCertPEM: []byte("garbage")}
	discovered, err = DiscoverNodes(context.Background(), []NodeConfig{backfillTestNode()}, orchTestLogger(), ekDiscoveryOptions(client))
	require.NoError(t, err)
	assert.Nil(t, discovered[0].DiscoveredEK)
}

func TestDiscoverNodes_ManualNodeEKFromConfig(t *testing.T) {
	ek := testEKCertPEM(t, 4001)
	node := NodeConfig{Hostname: "m1", Role: RoleWorker, MACs: []string{"aa:bb:cc:dd:02:01"}, EKCert: ek}
	discovered, err := DiscoverNodes(context.Background(), []NodeConfig{node}, orchTestLogger())
	require.NoError(t, err)
	require.NotNil(t, discovered[0].DiscoveredEK)
	assert.Equal(t, EKSourceConfig, discovered[0].DiscoveredEK.Source)
	assert.Equal(t, "4001", discovered[0].DiscoveredEK.Serial)
}
