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
	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/volume"
)

// volumeSection is the top-level section holding the storage classes.
const volumeSection = "volume"

// LoadVolumeConfig decodes and validates the volume section of v. An absent
// section, or one with no value, returns nil and no error. An unknown key
// returns *config.ErrUnknownConfigKeys, and an invalid section the error of
// volume.Config.Validate. The loader is not in pkg/config because gatewayd
// imports that package and must not reach pkg/storage/volume.
//
// platformd does not call it yet: no volume backend exists, and a section
// that is accepted and does nothing would mislead an operator.
func LoadVolumeConfig(v *viper.Viper) (*volume.Config, error) {
	if !v.IsSet(volumeSection) {
		return nil, nil
	}
	cfg := &volume.Config{}
	if err := config.CheckViperSection(v, volumeSection, cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, &config.WrappedError{Msg: "config: section " + volumeSection, Err: err}
	}
	return cfg, nil
}
