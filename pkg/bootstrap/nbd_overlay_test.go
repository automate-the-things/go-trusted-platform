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
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOverlayObject_AddressesAreUnique gives every node of one bootstrap its
// own address in the overlay network, and none of them the boot server's. A
// node added in front of the others moves nobody.
func TestOverlayObject_AddressesAreUnique(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 5)
	first := requireUniqueOverlayAddresses(t, cfg)

	added := NodeConfig{Hostname: "added", Role: RoleWorker, BootModel: BootModelDisklessNBD}
	cfg.Nodes = append([]NodeConfig{added}, cfg.Nodes...)
	second := requireUniqueOverlayAddresses(t, cfg)
	for hostname, node := range first.nodes {
		assert.Equal(t, node.address, second.nodes[hostname].address, hostname)
	}
}

func requireUniqueOverlayAddresses(t *testing.T, cfg *BootstrapConfig) *nbdOverlay {
	t.Helper()
	overlay, err := loadNBDOverlay(cfg)
	require.NoError(t, err)
	network := netip.MustParsePrefix(cfg.Deployer.NBD.OverlayNetwork)
	owner := map[netip.Addr]string{overlay.hub: "the boot server"}
	for i := range cfg.Nodes {
		hostname := cfg.Nodes[i].Hostname
		node, ok := overlay.nodes[hostname]
		require.True(t, ok, hostname)
		assert.True(t, network.Contains(node.address), "%s of %s", node.address, hostname)
		assert.Empty(t, owner[node.address], "%s of %s is taken", node.address, hostname)
		owner[node.address] = hostname
	}
	return overlay
}

// TestOverlayObject_StoredAddressTakenTwice gives the second of two nodes with
// one stored address a new address and leaves its key as it was.
func TestOverlayObject_StoredAddressTakenTwice(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 2)
	first := requireUniqueOverlayAddresses(t, cfg)
	second := first.nodes["nbd-1"]
	second.address = first.nodes["nbd-0"].address
	require.NoError(t, writeNBDOverlayNode(nbdOverlayStatePath(cfg.BackupsDir, "nbd-1"), second))

	again := requireUniqueOverlayAddresses(t, cfg)
	assert.True(t, again.nodes["nbd-1"].key.Equal(second.key))
}

func TestOverlayObject_NetworkFull(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 2)
	cfg.Deployer.NBD.OverlayNetwork = "198.51.100.0/30"
	_, err := loadNBDOverlay(cfg)
	assert.Equal(t, ErrNBDOverlayNetworkFull{Network: "198.51.100.0/30", Nodes: 2}, err)
	assert.Contains(t, err.Error(), "2 diskless-nbd nodes")
}

// TestOverlayObject_KeyFileIsPrivate stores a node's key for the operator only.
func TestOverlayObject_KeyFileIsPrivate(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 1)
	requireUniqueOverlayAddresses(t, cfg)

	path := nbdOverlayStatePath(cfg.BackupsDir, "nbd-0")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file stays behind")
}

// TestOverlayObject_DamagedKeyFile refuses a damaged file: a new key in its
// place would lock the running node out of its root volume.
func TestOverlayObject_DamagedKeyFile(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 1)
	path := nbdOverlayStatePath(cfg.BackupsDir, "nbd-0")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	for _, content := range []string{"", `{"private_key":"short"}`, `{"private_key":"c2hvcnQ="}`} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		_, err := loadNBDOverlay(cfg)
		var state ErrNBDOverlayState
		require.ErrorAs(t, err, &state, content)
		assert.Equal(t, "nbd-0", state.Hostname)
	}
}

func TestOverlayObject_Settings(t *testing.T) {
	missing := func(field string) error { return ErrMissingRequiredField{Field: field} }
	for name, tc := range map[string]struct {
		change func(*DeployerConfig)
		want   error
		field  string
	}{
		"no network":   {change: func(d *DeployerConfig) { d.NBD.OverlayNetwork = "" }, want: missing("deployer.nbd.overlay_network")},
		"no key":       {change: func(d *DeployerConfig) { d.NBD.OverlayKey = "" }, want: missing("deployer.nbd.overlay_key")},
		"no server IP": {change: func(d *DeployerConfig) { d.BootstrapServerIP = "" }, want: missing("deployer.bootstrap_server_ip")},
		"bad network":  {change: func(d *DeployerConfig) { d.NBD.OverlayNetwork = "overlay" }, field: "deployer.nbd.overlay_network"},
		"one address":  {change: func(d *DeployerConfig) { d.NBD.OverlayNetwork = "198.51.100.1/32" }, field: "deployer.nbd.overlay_network"},
		"server name":  {change: func(d *DeployerConfig) { d.BootstrapServerIP = "boot.test.local" }, field: "deployer.bootstrap_server_ip"},
		"no key file":  {change: func(d *DeployerConfig) { d.NBD.OverlayKey += ".absent" }, field: "deployer.nbd.overlay_key"},
		"literal key":  {change: func(d *DeployerConfig) { d.NBD.OverlayKey = "a literal" }, field: "deployer.nbd.overlay_key"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := nbdOverlayTestConfig(t, 1)
			tc.change(&cfg.Deployer)
			_, err := loadNBDOverlay(cfg)
			if tc.want != nil {
				assert.Equal(t, tc.want, err)
				return
			}
			var invalid ErrInvalidConfig
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, tc.field, invalid.Field)
			assert.NotContains(t, err.Error(), "a literal", "the setting may hold a key by mistake")
		})
	}
}

// TestOverlayObject_NoDisklessNodeNeedsNoSettings leaves a bootstrap without
// diskless-nbd nodes as it was.
func TestOverlayObject_NoDisklessNodeNeedsNoSettings(t *testing.T) {
	overlay, err := loadNBDOverlay(minimalConfig())
	require.NoError(t, err)
	assert.Nil(t, overlay)
}

// TestAddNBDPeers_MatchesTheProfile gives the boot server the public half of
// the key in the node's profile, and a disk node no peer.
func TestAddNBDPeers_MatchesTheProfile(t *testing.T) {
	cfg := nbdOverlayTestConfig(t, 1)
	cfg.Nodes = append(cfg.Nodes, NodeConfig{Hostname: "disk", Role: RoleWorker})
	infos := toDiscoveredNodeInfos([]DiscoveredNode{{NodeConfig: cfg.Nodes[0]}, {NodeConfig: cfg.Nodes[1]}})
	require.NoError(t, addNBDPeers(cfg, infos))

	overlay, err := loadNBDOverlay(cfg)
	require.NoError(t, err)
	node := overlay.nodes["nbd-0"]
	require.NotNil(t, infos[0].NBDPeer)
	assert.Equal(t, base64.StdEncoding.EncodeToString(node.key.PublicKey().Bytes()), infos[0].NBDPeer.PublicKey)
	assert.Equal(t, node.address.String(), infos[0].NBDPeer.Address)
	assert.Nil(t, infos[1].NBDPeer)

	infos[0].Hostname = "unlisted"
	assert.Equal(t, ErrNBDOverlayUnknownNode{Hostname: "unlisted"}, addNBDPeers(cfg, infos))
}

// TestDeployerNBDConfig_OverlayKey resolves the key's file beside
// bootstrap.yaml and lists a literal key as a plaintext secret.
func TestDeployerNBDConfig_OverlayKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bootstrap.yaml")
	doc := "deployer:\n  nbd:\n    overlay_key: file://hub.key\n    overlay_network: 198.51.100.0/24\n"
	require.NoError(t, os.WriteFile(path, []byte(doc), 0600))
	cfg, err := LoadBootstrapConfig(path)
	require.NoError(t, err)
	assert.Equal(t, SchemeFile+filepath.Join(dir, "hub.key"), cfg.Deployer.NBD.OverlayKey)

	schema := reflect.TypeFor[BootstrapConfig]()
	found, err := PlaintextSecretFields([]byte(doc), schema)
	require.NoError(t, err)
	assert.Empty(t, found)
	found, err = PlaintextSecretFields([]byte(strings.Replace(doc, SchemeFile, "", 1)), schema)
	require.NoError(t, err)
	assert.Equal(t, []string{"deployer.nbd.overlay_key"}, found)
}

// nbdOverlayTestConfig is a bootstrap of n diskless-nbd nodes whose hub key
// is made for the test.
func nbdOverlayTestConfig(t *testing.T, n int) *BootstrapConfig {
	t.Helper()
	hub, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "hub.key")
	encoded := base64.StdEncoding.EncodeToString(hub.Bytes()) + "\n"
	require.NoError(t, os.WriteFile(keyFile, []byte(encoded), 0600))

	cfg := minimalConfig()
	cfg.BackupsDir = t.TempDir()
	cfg.Deployer.BootstrapServerIP = "192.0.2.1"
	cfg.Deployer.NBD = DeployerNBDConfig{OverlayKey: SchemeFile + keyFile, OverlayNetwork: "198.51.100.0/24"}
	cfg.Nodes = nil
	for i := range n {
		cfg.Nodes = append(cfg.Nodes, NodeConfig{
			Hostname:  "nbd-" + strconv.Itoa(i),
			Role:      RoleWorker,
			BootModel: BootModelDisklessNBD,
		})
	}
	return cfg
}
