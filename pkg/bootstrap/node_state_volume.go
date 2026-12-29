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
	"errors"
	"maps"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"
)

// stateVolumeSectorSize is the unit of a state volume's size: a block device
// holds whole 512-byte sectors.
const stateVolumeSectorSize = 512

// NodeStorageConfig is a node's storage beyond the root it boots.
type NodeStorageConfig struct {
	// StateVolume is the volume that keeps a diskless node's state over a
	// restart. Nil means none: the node forgets everything but its TPM's
	// keys.
	StateVolume *StateVolumeConfig `yaml:"state_volume,omitempty" json:"state_volume,omitempty"`
}

// StateVolumeConfig describes the state volume of a node with
// boot_model: diskless.
type StateVolumeConfig struct {
	// Size is the volume's size in bytes, a multiple of 512. Required.
	Size int64 `yaml:"size" json:"size"`
	// Class is the storage class that holds the volume; empty means the
	// default class.
	Class string `yaml:"class,omitempty" json:"class,omitempty"`
}

// UnmarshalYAML reads the size as a whole number that fits its type. YAML
// alone rounds a fraction down.
func (v *StateVolumeConfig) UnmarshalYAML(value *yaml.Node) error {
	var shadow struct {
		Size  yaml.Node `yaml:"size"`
		Class string    `yaml:"class"`
	}
	if _, err := decodeStorageKeys(value, "storage.state_volume", "size", "class"); err != nil {
		return err
	}
	if err := value.Decode(&shadow); err != nil {
		return err
	}
	v.Size, v.Class = 0, shadow.Class
	size := &shadow.Size
	if size.Kind == yaml.AliasNode {
		size = size.Alias
	}
	if size.IsZero() {
		return nil
	}
	parsed, err := strconv.ParseInt(size.Value, 0, 64)
	switch {
	case errors.Is(err, strconv.ErrRange):
		return ErrInvalidStateVolume{Field: "size", Value: size.Value, Reason: "out of range"}
	case err != nil:
		return ErrInvalidStateVolume{Field: "size", Value: size.Value, Reason: "expected a whole number of bytes"}
	}
	v.Size = parsed
	return nil
}

// decodeNodeStorage reads a node's storage object, and names the node in the
// error of a state volume that cannot be read.
func decodeNodeStorage(hostname string, value *yaml.Node) (*NodeStorageConfig, error) {
	if value.IsZero() {
		return nil, nil
	}
	var storage *NodeStorageConfig
	if err := value.Decode(&storage); err != nil {
		var invalid ErrInvalidStateVolume
		if errors.As(err, &invalid) {
			invalid.Hostname = hostname
			return nil, invalid
		}
		var unknown ErrUnknownStorageKey
		if errors.As(err, &unknown) {
			unknown.Hostname = hostname
			return nil, unknown
		}
		return nil, err
	}
	return storage, nil
}

// UnmarshalYAML refuses a key it does not know, and a state_volume with
// nothing under it: YAML alone reads both as a node without a state volume.
func (s *NodeStorageConfig) UnmarshalYAML(value *yaml.Node) error {
	keys, err := decodeStorageKeys(value, "storage", "state_volume")
	if err != nil {
		return err
	}
	s.StateVolume = nil
	volume, set := keys["state_volume"]
	if !set {
		return nil
	}
	if err := volume.Decode(&s.StateVolume); err != nil {
		return err
	}
	if s.StateVolume == nil {
		return ErrInvalidStateVolume{Field: "size", Reason: "required, in bytes"}
	}
	return nil
}

// decodeStorageKeys reads the object at path, and refuses a key that is not
// one of known.
func decodeStorageKeys(value *yaml.Node, path string, known ...string) (map[string]yaml.Node, error) {
	var keys map[string]yaml.Node
	if err := value.Decode(&keys); err != nil {
		return nil, err
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if !slices.Contains(known, key) {
			return nil, ErrUnknownStorageKey{Key: path + "." + key}
		}
	}
	return keys, nil
}

// StateVolume is the node's state volume, or nil when it has none.
func (n *NodeConfig) StateVolume() *StateVolumeConfig {
	if n.Storage == nil {
		return nil
	}
	return n.Storage.StateVolume
}

// manifestStateVolume is the node's state volume as the bootstrap container's
// manifest carries it.
func (n *NodeConfig) manifestStateVolume() *container.ManifestStateVolume {
	v := n.StateVolume()
	if v == nil {
		return nil
	}
	return &container.ManifestStateVolume{Size: v.Size, Class: v.Class}
}

// validateStateVolume checks the node's state volume, and refuses a valid one
// because nothing serves it yet. That refusal comes last, so a wrong setting
// is named first.
func (n *NodeConfig) validateStateVolume() error {
	if err := n.checkStateVolume(nbdBuilt); err != nil {
		return err
	}
	if n.StateVolume() != nil {
		return ErrStateVolumeNotServed{Hostname: n.Hostname}
	}
	return nil
}

// checkStateVolume holds a state volume to a node with boot_model: diskless,
// to a whole number of sectors, and to a build that has NBD, which carries
// the volume to the node.
func (n *NodeConfig) checkStateVolume(hasNBD bool) error {
	v := n.StateVolume()
	if v == nil {
		return nil
	}
	if model := n.EffectiveBootModel(); model != BootModelDiskless {
		return ErrStateVolumeBootModel{Hostname: n.Hostname, BootModel: model}
	}
	reason := ""
	switch {
	case v.Size == 0:
		reason = "required, in bytes"
	case v.Size < 0:
		reason = "must be positive"
	case v.Size%stateVolumeSectorSize != 0:
		reason = "must be a multiple of " + strconv.Itoa(stateVolumeSectorSize) + " bytes"
	}
	if reason != "" {
		return ErrInvalidStateVolume{Hostname: n.Hostname, Field: "size", Value: strconv.FormatInt(v.Size, 10), Reason: reason}
	}
	if !hasNBD {
		return ErrStateVolumeNBDNotBuilt{Hostname: n.Hostname}
	}
	return nil
}
