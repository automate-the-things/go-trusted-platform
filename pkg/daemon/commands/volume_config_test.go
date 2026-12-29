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

package commands

import (
	"bytes"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/volume"
)

// volumeViper reads the YAML document doc into a new viper instance.
func volumeViper(t *testing.T, doc string) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(bytes.NewBufferString(doc)))
	return v
}

// TestVolumeConfig_Absent returns no configuration and no error when the
// section is missing or has no value.
func TestVolumeConfig_Absent(t *testing.T) {
	for _, doc := range []string{"other: 1\n", "volume:\n"} {
		cfg, err := LoadVolumeConfig(volumeViper(t, doc))
		require.NoError(t, err, doc)
		assert.Nil(t, cfg, doc)
	}
}

// TestVolumeConfig_Validate decodes a valid section into every field and
// returns the typed error of volume.Config.Validate for an invalid one.
func TestVolumeConfig_Validate(t *testing.T) {
	cfg, err := LoadVolumeConfig(volumeViper(t, `
volume:
  default-class: general
  classes:
    - name: general
      provider: local
      volume-group: vg0
      node-id: node-1
      settings: {thin_pool: tp0}
      defaults: {fstype: xfs}
    - name: replicated
      provider: drbd
      defaults: {replicas: 3}
`))
	require.NoError(t, err)
	assert.Equal(t, &volume.Config{
		DefaultClass: "general",
		Classes: []volume.StorageClass{
			{
				Name:        "general",
				Provider:    volume.ProviderLocal,
				VolumeGroup: "vg0",
				NodeID:      "node-1",
				Settings:    map[string]string{"thin_pool": "tp0"},
				Defaults:    volume.VolumeDefaults{FSType: "xfs"},
			},
			{
				Name:     "replicated",
				Provider: volume.ProviderDRBD,
				Defaults: volume.VolumeDefaults{Replicas: 3},
			},
		},
	}, cfg)

	for _, tc := range []struct {
		name, doc string
		want      error
	}{
		{"empty section", "volume: {}\n", volume.ErrNoClasses},
		{"unknown provider", "volume:\n  classes: [{name: a, provider: nfs}]\n", volume.ErrUnknownProvider},
		{"unknown default class", "volume:\n  default-class: b\n  classes: [{name: a, provider: local}]\n", volume.ErrUnknownDefaultClass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadVolumeConfig(volumeViper(t, tc.doc))
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, cfg)
		})
	}
}

// TestVolumeConfig_UnknownKey refuses keys the section's types do not have,
// at the top level and inside a class.
func TestVolumeConfig_UnknownKey(t *testing.T) {
	cfg, err := LoadVolumeConfig(volumeViper(t, `
volume:
  default_class: a
  classes: [{name: a, provider: local, volume_group: vg0}]
`))
	var target *config.ErrUnknownConfigKeys
	require.ErrorAs(t, err, &target)
	assert.Nil(t, cfg)
	assert.Equal(t, "volume", target.Section)
	assert.Equal(t, []config.UnknownKey{
		{Path: "volume.classes[0].volume_group"},
		{Path: "volume.default_class"},
	}, target.Keys)
}
