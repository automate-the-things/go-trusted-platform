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
	"bytes"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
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
// sdn.transit, network.subnets …) must fail the load, not be ignored.
var strictSections = []strictSection{
	{name: "network", target: func() any { return &installer.NetworkConfig{} }},
	{name: "sdn", target: func() any { return &sdn.Config{} }},
}

// retiredKey is one key of a section that is not checked as a whole, or, with
// an empty key, a whole section, refused by name because the shipped files
// carried it and platformd does not read it.
type retiredKey struct {
	section string
	key     string
}

// retiredKeys are refused on every loader path. certificate-authority is not
// a strict section: the shipped files carry other keys there that no field
// accepts (require-password, quantum-safe, system-cert-pool …), and each
// needs its own decision. platform-ca is refused alone: it looked like the
// choice of the issuing CA, which is selected-ca, and was silently ignored.
// proxy is refused whole: the reverse proxy's routes and pools are made
// through the API, and a node's file is no second writer of them (SPEC row
// platform-writer-class). gatewayd's own file keeps its proxy: section.
var retiredKeys = []retiredKey{
	{section: "certificate-authority", key: "platform-ca"},
	{section: "proxy"},
}

// CheckPlatformConfigViper refuses unknown keys in the strictly checked
// sections of the configuration v holds (platformd's viper load path).
func CheckPlatformConfigViper(v *viper.Viper) error {
	for _, s := range strictSections {
		if err := config.CheckViperSection(v, s.name, s.target()); err != nil {
			return err
		}
	}
	if r := findRetiredKey(v); r != nil {
		return r.refusal(0)
	}
	return nil
}

// path is the key's full viper path.
func (r *retiredKey) path() string {
	if r.key == "" {
		return r.section
	}
	return r.section + "." + r.key
}

// refusal is the error for r found at line (0 when unknown).
func (r *retiredKey) refusal(line int) error {
	return &config.ErrUnknownConfigKeys{
		Section: r.section,
		Keys:    []config.UnknownKey{{Path: r.path(), Line: line}},
	}
}

// findRetiredKey returns the first retiredKeys entry v holds, or nil. Both
// loader paths decide presence here, so they agree on viper's reading of a
// file: key case is ignored and merges are applied. IsSet misses a key with
// a null value and AllKeys one with an empty mapping, so both are asked.
func findRetiredKey(v *viper.Viper) *retiredKey {
	keys := v.AllKeys()
	for i := range retiredKeys {
		r := &retiredKeys[i]
		if v.IsSet(r.path()) {
			return r
		}
		for _, k := range keys {
			if k == r.path() || strings.HasPrefix(k, r.path()+".") {
				return r
			}
		}
	}
	return nil
}

// checkRetiredKeysYAML refuses every retiredKeys entry present in doc, with
// its line.
func checkRetiredKeysYAML(doc []byte) error {
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(bytes.NewReader(doc)); err != nil {
		return &WrappedError{Msg: "failed to read the platform configuration", Err: err}
	}
	r := findRetiredKey(v)
	if r == nil {
		return nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil || len(root.Content) == 0 {
		return r.refusal(0)
	}
	return r.refusal(yamlKeyLine(root.Content[0], r.path()))
}

// yamlKeyLine returns the line of the key at the dotted path under n, or 0.
// It follows aliases and merges and ignores key case, as viper's reading
// does; a document viper read has no alias cycle.
func yamlKeyLine(n *yaml.Node, path string) int {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind == yaml.SequenceNode { // the sources of a merge list
		for _, source := range n.Content {
			if line := yamlKeyLine(source, path); line > 0 {
				return line
			}
		}
		return 0
	}
	if n.Kind != yaml.MappingNode {
		return 0
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if key.ShortTag() == "!!merge" {
			merges = append(merges, value)
			continue
		}
		name := key.Value
		if key.Kind == yaml.AliasNode {
			name = key.Alias.Value
		}
		name = strings.ToLower(name)
		if name == path {
			return key.Line
		}
		if rest, ok := strings.CutPrefix(path, name+"."); ok {
			if line := yamlKeyLine(value, rest); line > 0 {
				return line
			}
		}
	}
	for _, m := range merges {
		if line := yamlKeyLine(m, path); line > 0 {
			return line
		}
	}
	return 0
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
