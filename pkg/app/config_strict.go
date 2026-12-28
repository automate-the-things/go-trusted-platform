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

package app

import (
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
)

// strictSection is one platform-config section whose unknown keys are
// errors, with a constructor for a fresh value of its Go type.
type strictSection struct {
	name   string
	target func() any
}

// strictSections are the sections checked for unknown keys on every loader
// path. Pre-release, a key the schema no longer has (sdn.networks,
// sdn.transit, network.subnets, proxy route required-roles …) must fail the
// load, not be ignored.
var strictSections = []strictSection{
	{name: "network", target: func() any { return &installer.NetworkConfig{} }},
	{name: "sdn", target: func() any { return &sdn.Config{} }},
	{name: "proxy", target: func() any { return &proxy.ControlPlaneConfig{} }},
}

// retiredKey is one key of a section that is not checked as a whole, refused
// by name because the shipped files carried it and it was never read.
type retiredKey struct {
	section string
	key     string
}

// retiredKeys are refused on every loader path. certificate-authority is not
// a strict section: the shipped files carry other keys there that no field
// accepts (require-password, quantum-safe, system-cert-pool …), and each
// needs its own decision. platform-ca is refused alone: it looked like the
// choice of the issuing CA, which is selected-ca, and was silently ignored.
var retiredKeys = []retiredKey{
	{section: "certificate-authority", key: "platform-ca"},
}

// CheckPlatformConfigViper refuses unknown keys in the strictly checked
// sections of the configuration v holds (platformd's viper load path).
func CheckPlatformConfigViper(v *viper.Viper) error {
	for _, s := range strictSections {
		if err := config.CheckViperSection(v, s.name, s.target()); err != nil {
			return err
		}
	}
	for _, r := range retiredKeys {
		if v.IsSet(r.section + "." + r.key) {
			return &config.ErrUnknownConfigKeys{
				Section: r.section,
				Keys:    []config.UnknownKey{{Path: r.section + "." + r.key}},
			}
		}
	}
	return nil
}

// checkRetiredKeysYAML refuses every retiredKeys entry present in doc, with
// its line.
func checkRetiredKeysYAML(doc []byte) error {
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil || len(root.Content) == 0 {
		// A parse error is the strict section checks' to report.
		return nil
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil
	}
	for _, r := range retiredKeys {
		for i := 0; i+1 < len(top.Content); i += 2 {
			if top.Content[i].Value != r.section {
				continue
			}
			sec := top.Content[i+1]
			for sec.Kind == yaml.AliasNode && sec.Alias != nil {
				sec = sec.Alias
			}
			if sec.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(sec.Content); j += 2 {
				if k := sec.Content[j]; k.Value == r.key {
					return &config.ErrUnknownConfigKeys{
						Section: r.section,
						Keys:    []config.UnknownKey{{Path: r.section + "." + r.key, Line: k.Line}},
					}
				}
			}
		}
	}
	return nil
}

// CheckPlatformConfigYAML refuses unknown keys, with their lines, in the
// strictly checked sections of a platform config document (the yaml
// loaders of platformctl install and diskimage assemble).
func CheckPlatformConfigYAML(doc []byte) error {
	for _, s := range strictSections {
		if err := config.CheckYAMLSection(doc, s.name, s.target()); err != nil {
			return err
		}
	}
	return checkRetiredKeysYAML(doc)
}
