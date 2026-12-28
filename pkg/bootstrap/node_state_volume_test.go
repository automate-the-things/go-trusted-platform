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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// stateVolumeNode is a diskless node with a state volume of size bytes.
func stateVolumeNode(size int64) NodeConfig {
	return NodeConfig{
		Hostname:  "d1",
		BootModel: BootModelDiskless,
		Storage:   &NodeStorageConfig{StateVolume: &StateVolumeConfig{Size: size}},
	}
}

func TestNodeStateVolume_DisklessNodesOnly(t *testing.T) {
	diskless := stateVolumeNode(1 << 30)
	require.NoError(t, diskless.checkStateVolume(true))

	for name, change := range map[string]func(*NodeConfig){
		"generic disk node": func(n *NodeConfig) { n.BootModel = "" },
		"Pi with its default model": func(n *NodeConfig) {
			n.Platform, n.BootModel = PlatformRaspberryPi, ""
		},
		"sd":           func(n *NodeConfig) { n.BootModel = BootModelSD },
		"diskless-nbd": func(n *NodeConfig) { n.BootModel = BootModelDisklessNBD },
	} {
		t.Run(name, func(t *testing.T) {
			node := stateVolumeNode(1 << 30)
			change(&node)
			err := node.checkStateVolume(true)
			var refused ErrStateVolumeBootModel
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, ErrStateVolumeBootModel{Hostname: "d1", BootModel: node.EffectiveBootModel()}, refused)
			assert.Contains(t, err.Error(), "d1")
			assert.Contains(t, err.Error(), "storage.state_volume")
		})
	}

	for name, storage := range map[string]*NodeStorageConfig{"no storage": nil, "no state volume": {}} {
		node := NodeConfig{Hostname: "disk", Storage: storage}
		require.NoError(t, node.validateStateVolume(), name)
	}
}

func TestNodeStateVolume_SizeRequired(t *testing.T) {
	for _, size := range []int64{0, -512, 1, 511, 513, 1<<63 - 1} {
		node := stateVolumeNode(size)
		err := node.checkStateVolume(true)
		var invalid ErrInvalidStateVolume
		require.ErrorAs(t, err, &invalid, "size %d", size)
		assert.Equal(t, "d1", invalid.Hostname)
		assert.Equal(t, "size", invalid.Field)
		assert.Contains(t, err.Error(), "d1")
		assert.Contains(t, err.Error(), "storage.state_volume.size")
	}
	for _, size := range []int64{512, 1 << 30, 1<<63 - 512} {
		node := stateVolumeNode(size)
		require.NoError(t, node.checkStateVolume(true), "size %d", size)
	}

	// A value that is no int64 is named when the file is read: YAML would
	// round 1.5 down, and report an overflow without the node.
	for _, value := range []string{"9223372036854775808", "99999999999999999999999", "-9223372036854775809", "1.5", "10Gi", "[512]"} {
		var node NodeConfig
		err := yaml.Unmarshal([]byte("storage: {state_volume: {size: "+value+"}}\nhostname: d1\n"), &node)
		var invalid ErrInvalidStateVolume
		require.ErrorAs(t, err, &invalid, value)
		assert.Equal(t, "d1", invalid.Hostname, value)
		assert.Equal(t, "size", invalid.Field, value)
	}
}

func TestNodeStateVolume_ReadFromYAML(t *testing.T) {
	var node NodeConfig
	require.NoError(t, yaml.Unmarshal([]byte("hostname: d1\nstorage:\n  state_volume:\n    size: 1073741824\n    class: fast\n"), &node))
	assert.Equal(t, &StateVolumeConfig{Size: 1 << 30, Class: "fast"}, node.StateVolume())

	written, err := yaml.Marshal(&node)
	require.NoError(t, err)
	var again NodeConfig
	require.NoError(t, yaml.Unmarshal(written, &again))
	assert.Equal(t, node.StateVolume(), again.StateVolume())

	var without NodeConfig
	require.NoError(t, yaml.Unmarshal([]byte("hostname: d2\n"), &without))
	assert.Nil(t, without.StateVolume())

	// An object without a size is a state volume without one, not none.
	var empty NodeConfig
	require.NoError(t, yaml.Unmarshal([]byte("hostname: d3\nboot_model: diskless\nstorage: {state_volume: {}}\n"), &empty))
	var invalid ErrInvalidStateVolume
	require.ErrorAs(t, empty.checkStateVolume(true), &invalid)

	var malformed NodeConfig
	require.Error(t, yaml.Unmarshal([]byte("hostname: d4\nstorage: {state_volume: 512}\n"), &malformed))
}

// TestNodeStateVolume_IncompleteOrMistypedRefused: a node whose file asks for a
// state volume never loads as a node without one, or on another class.
func TestNodeStateVolume_IncompleteOrMistypedRefused(t *testing.T) {
	for _, storage := range []string{"{state_volume: }", "{state_volume: null}", "{state_volume: ~}"} {
		var node NodeConfig
		err := yaml.Unmarshal([]byte("hostname: d1\nstorage: "+storage+"\n"), &node)
		var invalid ErrInvalidStateVolume
		require.ErrorAs(t, err, &invalid, storage)
		assert.Equal(t, "d1", invalid.Hostname, storage)
		assert.Equal(t, "size", invalid.Field, storage)
	}

	for storage, key := range map[string]string{
		"{state-volume: {size: 512}}":                      "storage.state-volume",
		"{state_volume: {size: 512, storage_class: fast}}": "storage.state_volume.storage_class",
	} {
		var node NodeConfig
		err := yaml.Unmarshal([]byte("hostname: d1\nstorage: "+storage+"\n"), &node)
		var unknown ErrUnknownStorageKey
		require.ErrorAs(t, err, &unknown, storage)
		assert.Equal(t, ErrUnknownStorageKey{Hostname: "d1", Key: key}, unknown)
		assert.Contains(t, err.Error(), "d1")
		assert.Contains(t, err.Error(), key)
	}

	// Anchors, aliases and merge keys still read.
	var nodes []NodeConfig
	require.NoError(t, yaml.Unmarshal([]byte(`- hostname: d1
  storage: {state_volume: &volume {size: 512, class: fast}}
- hostname: d2
  storage: {state_volume: *volume}
- hostname: d3
  storage: {state_volume: {<<: *volume, size: 1024}}
`), &nodes))
	assert.Equal(t, &StateVolumeConfig{Size: 512, Class: "fast"}, nodes[1].StateVolume())
	assert.Equal(t, &StateVolumeConfig{Size: 1024, Class: "fast"}, nodes[2].StateVolume())
}

func TestNodeStateVolume_WithoutTheNBDTagRefused(t *testing.T) {
	node := stateVolumeNode(1 << 30)
	err := node.checkStateVolume(false)
	assert.Equal(t, ErrStateVolumeNBDNotBuilt{Hostname: "d1"}, err)
	require.ErrorIs(t, err, disklessroot.ErrNBDNotBuilt)
	assert.Contains(t, err.Error(), "nbd build tag")

	// A wrong setting is named before the build that cannot serve it.
	wrong := stateVolumeNode(1)
	var invalid ErrInvalidStateVolume
	require.ErrorAs(t, wrong.checkStateVolume(false), &invalid)

	if !nbdBuilt {
		config := minimalConfig()
		config.Nodes[0].BootModel, config.Nodes[0].Storage = node.BootModel, node.Storage
		require.ErrorIs(t, config.ValidateDefinition(), disklessroot.ErrNBDNotBuilt)
	}
}

func TestNodeStateVolume_RefusedUntilServed(t *testing.T) {
	config := minimalConfig()
	config.Nodes[0].BootModel = BootModelDiskless
	require.NoError(t, config.ValidateDefinition())

	// A wrong setting is named first.
	config.Nodes[0].Storage = stateVolumeNode(513).Storage
	var invalid ErrInvalidStateVolume
	require.ErrorAs(t, config.ValidateDefinition(), &invalid)

	config.Nodes[0].Storage = stateVolumeNode(1 << 30).Storage
	err := config.ValidateDefinition()
	if !nbdBuilt {
		assert.Equal(t, ErrStateVolumeNBDNotBuilt{Hostname: config.Nodes[0].Hostname}, err)
		return
	}
	assert.Equal(t, ErrStateVolumeNotServed{Hostname: config.Nodes[0].Hostname}, err)
	assert.Contains(t, err.Error(), config.Nodes[0].Hostname)
	assert.Contains(t, err.Error(), "storage.state_volume")
}

// TestNodeStateVolume_ReachesTheManifest: the container learns the setting of
// each node, and learns nothing for a node without one.
func TestNodeStateVolume_ReachesTheManifest(t *testing.T) {
	node := stateVolumeNode(1 << 30)
	node.Storage.StateVolume.Class = "fast"
	infos := toDiscoveredNodeInfos([]DiscoveredNode{{NodeConfig: node}, {NodeConfig: NodeConfig{Hostname: "disk"}}})
	assert.Equal(t, &container.ManifestStateVolume{Size: 1 << 30, Class: "fast"}, infos[0].StateVolume)
	assert.Nil(t, infos[1].StateVolume)
}
