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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
)

const strictGoodPlatform = `
hostname: cp-01
network:
  role: compute
  ip-forward: false
  platform-vrf: {address: 198.18.144.20/32}
  bridges:
    - name: br-fabric
      type: ovs
      interfaces: [bond0]
  bonds:
    - name: bond0
      type: ovs
      mode: balance-tcp
      interfaces: [eth6, eth7]
      vlans:
        - {zone: fabric, ipv4-address: 198.18.1.20/24, auto-start: true}
sdn:
  enabled: true
  environment: {id: 4, ula: fd12:3456:789a::/48}
  ovs: {socket: /var/run/openvswitch/db.sock, bridge: br-fabric}
proxy:
  pools:
    - {id: web, backends: [{url: "https://198.18.1.30:8443"}]}
  routes:
    - id: web
      path-prefix: /
      pool: web
      auth: {mode: token, required-scopes: ["proxy:read"], attestation-max-age: 5m}
`

// strictRolesProxy is a proxy route still naming the removed required-roles
// (#926); the load must fail on it, not ignore it.
const strictRolesProxy = `
proxy:
  routes:
    - id: web
      path-prefix: /
      pool: web
      auth: {mode: token, required-roles: [admin]}
`

const strictStalePlatform = `
network:
  subnets: []
  bridges:
    - name: br-fabric
      members: [bond0]
sdn:
  enabled: true
  environment: {id: 4}
  networks: []
  transit: {vlan: 10}
`

func unknownPaths(t *testing.T, err error) []string {
	t.Helper()
	var target *config.ErrUnknownConfigKeys
	require.True(t, errors.As(err, &target), "got %v", err)
	out := make([]string, len(target.Keys))
	for i, k := range target.Keys {
		out[i] = k.Path
	}
	return out
}

// TestCheckPlatformConfigYAML accepts the current schema and refuses stale
// network and sdn keys with their paths and lines.
func TestCheckPlatformConfigYAML(t *testing.T) {
	require.NoError(t, CheckPlatformConfigYAML([]byte(strictGoodPlatform)))

	err := CheckPlatformConfigYAML([]byte(strictStalePlatform))
	assert.Equal(t, []string{"network.bridges[0].members", "network.subnets"}, unknownPaths(t, err))
	assert.Contains(t, err.Error(), "line 6")

	err = CheckPlatformConfigYAML([]byte("sdn:\n  enabled: true\n  networks: []\n  transit: {vlan: 10}\n"))
	assert.Equal(t, []string{"sdn.networks", "sdn.transit"}, unknownPaths(t, err))

	err = CheckPlatformConfigYAML([]byte(strictRolesProxy))
	assert.Equal(t, []string{"proxy.routes[0].auth.required-roles"}, unknownPaths(t, err))
}

// TestCheckPlatformConfigYAML_SelfMerge refuses a section that merges
// itself with an error; the check must not recurse without end.
func TestCheckPlatformConfigYAML_SelfMerge(t *testing.T) {
	for _, section := range []string{"network", "sdn", "proxy"} {
		require.Error(t, CheckPlatformConfigYAML([]byte(section+": &n {<<: *n}\n")), section)
	}
}

func platformViper(t *testing.T, doc string) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(bytes.NewBufferString(doc)))
	return v
}

// TestCheckPlatformConfigViper applies the same refusal on platformd's
// viper load path.
func TestCheckPlatformConfigViper(t *testing.T) {
	require.NoError(t, CheckPlatformConfigViper(platformViper(t, strictGoodPlatform)))

	err := CheckPlatformConfigViper(platformViper(t, strictStalePlatform))
	assert.ElementsMatch(t, []string{"network.bridges[0].members", "network.subnets"}, unknownPaths(t, err))

	err = CheckPlatformConfigViper(platformViper(t, "sdn:\n  enabled: true\n  networks: []\n  transit: {vlan: 10}\n"))
	assert.ElementsMatch(t, []string{"sdn.networks", "sdn.transit"}, unknownPaths(t, err))

	err = CheckPlatformConfigViper(platformViper(t, strictRolesProxy))
	assert.Equal(t, []string{"proxy.routes[0].auth.required-roles"}, unknownPaths(t, err))
}

// TestCheckPlatformConfig_RetiredCAKey: certificate-authority.platform-ca
// was never read (the issuing CA is selected-ca), so both loader paths
// refuse it by name, the YAML path with its line, and leave the section's
// other keys alone.
func TestCheckPlatformConfig_RetiredCAKey(t *testing.T) {
	const retired = "hostname: cp-01\ncertificate-authority:\n  require-password: false\n  platform-ca: 1\n"
	const current = "hostname: cp-01\ncertificate-authority:\n  require-password: false\n  selected-ca: 1\n"

	t.Run("yaml", func(t *testing.T) {
		require.NoError(t, CheckPlatformConfigYAML([]byte(current)))
		err := CheckPlatformConfigYAML([]byte(retired))
		assert.Equal(t, []string{"certificate-authority.platform-ca"}, unknownPaths(t, err))
		var target *config.ErrUnknownConfigKeys
		require.True(t, errors.As(err, &target))
		assert.Equal(t, "certificate-authority", target.Section)
		assert.Equal(t, 4, target.Keys[0].Line)
	})

	t.Run("viper", func(t *testing.T) {
		require.NoError(t, CheckPlatformConfigViper(platformViper(t, current)))
		err := CheckPlatformConfigViper(platformViper(t, retired))
		assert.Equal(t, []string{"certificate-authority.platform-ca"}, unknownPaths(t, err))
	})
}

// TestCheckPlatformConfig_RetiredCAKeyRepresentations: both loader paths
// give one answer for every way a file can carry, or not carry, the retired
// key; the YAML path adds its line.
func TestCheckPlatformConfig_RetiredCAKeyRepresentations(t *testing.T) {
	const retiredPath = "certificate-authority.platform-ca"
	for _, tc := range []struct {
		name string
		doc  string
		line int // 0: accepted
	}{
		{name: "key in another case", doc: "certificate-authority:\n  Platform-CA: 1\n", line: 2},
		{name: "section in another case", doc: "Certificate-Authority:\n  platform-ca: 1\n", line: 2},
		{name: "null value", doc: "certificate-authority:\n  platform-ca:\n", line: 2},
		{name: "tilde value", doc: "certificate-authority:\n  selected-ca: 1\n  platform-ca: ~\n", line: 3},
		{name: "empty mapping", doc: "certificate-authority:\n  platform-ca: {}\n", line: 2},
		{name: "mapping value", doc: "certificate-authority:\n  platform-ca: {index: 1}\n", line: 2},
		{name: "quoted key", doc: "certificate-authority:\n  \"platform-ca\": 1\n", line: 2},
		{name: "dotted key", doc: "certificate-authority.platform-ca: 1\n", line: 1},
		{name: "section alias", doc: "x-ca: &ca\n  platform-ca: 1\ncertificate-authority: *ca\n", line: 2},
		{name: "merge", doc: "x-ca: &ca\n  platform-ca: 1\ncertificate-authority:\n  <<: *ca\n  selected-ca: 1\n", line: 2},
		{name: "merge of a null", doc: "x-ca: &ca\n  platform-ca:\ncertificate-authority:\n  <<: *ca\n", line: 2},
		{name: "merge list", doc: "x-a: &a {default-validity: 1}\nx-b: &b\n  platform-ca: 1\ncertificate-authority:\n  <<: [*a, *b]\n", line: 3},
		{name: "nested merge", doc: "x-a: &a\n  platform-ca: 1\nx-b: &b\n  <<: *a\ncertificate-authority:\n  <<: *b\n", line: 2},
		{name: "section from a top-level merge", doc: "<<:\n  certificate-authority:\n    platform-ca: 1\nhostname: cp-01\n", line: 3},

		{name: "empty document", doc: ""},
		{name: "null section", doc: "certificate-authority:\n"},
		{name: "same key in another section", doc: "x-ca:\n  platform-ca: 1\n"},
		{name: "longer key", doc: "certificate-authority:\n  platform-ca-file: a.pem\n"},
		{name: "merged section replaced by the file's own", doc: "<<:\n  certificate-authority:\n    platform-ca: 1\ncertificate-authority:\n  selected-ca: 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yamlErr := CheckPlatformConfigYAML([]byte(tc.doc))
			viperErr := CheckPlatformConfigViper(platformViper(t, tc.doc))
			if tc.line == 0 {
				require.NoError(t, yamlErr)
				require.NoError(t, viperErr)
				return
			}
			assert.Equal(t, []string{retiredPath}, unknownPaths(t, viperErr))
			assert.Equal(t, []string{retiredPath}, unknownPaths(t, yamlErr))
			var target *config.ErrUnknownConfigKeys
			require.ErrorAs(t, yamlErr, &target)
			assert.Equal(t, tc.line, target.Keys[0].Line)
		})
	}
}

// fileViper reads doc from a file called name, as platformd does.
func fileViper(t *testing.T, name, doc string) *viper.Viper {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	v := viper.New()
	v.SetConfigFile(path)
	if filepath.Ext(name) == "" {
		v.SetConfigType("yaml")
	}
	require.NoError(t, v.ReadInConfig())
	return v
}

// TestCheckPlatformConfig_AmbiguousCASection: a file that spells the
// certificate-authority section in several letter cases is refused on both
// loader paths, because viper keeps one spelling and could drop the one with
// the retired key. One spelling, in any case, is not ambiguous.
func TestCheckPlatformConfig_AmbiguousCASection(t *testing.T) {
	const lower, title = "certificate-authority", "Certificate-Authority"
	for _, tc := range []struct {
		name      string
		doc       string
		spellings []string // nil: accepted
	}{
		{name: "retired key in the lower-case section", doc: lower + ": {platform-ca: 1}\n" + title + ": {selected-ca: 1}\n", spellings: []string{title, lower}},
		{name: "retired key in the other section", doc: title + ": {platform-ca: 1}\n" + lower + ": {selected-ca: 1}\n", spellings: []string{title, lower}},
		{name: "no lower-case section", doc: "CERTIFICATE-AUTHORITY: {platform-ca: 1}\n" + title + ": {selected-ca: 1}\n", spellings: []string{"CERTIFICATE-AUTHORITY", title}},
		{name: "no retired key", doc: lower + ": {selected-ca: 1}\n" + title + ": {default-validity: 1}\n", spellings: []string{title, lower}},
		{name: "one spelling from a merge", doc: "<<: {" + title + ": {platform-ca: 1}}\n" + lower + ": {selected-ca: 1}\n", spellings: []string{title, lower}},
		{name: "one spelling", doc: title + ": {selected-ca: 1}\n"},
		{name: "nested section of the same name", doc: "x-ca: {" + title + ": {}}\n" + lower + ": {selected-ca: 1}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for path, err := range map[string]error{
				"yaml":              CheckPlatformConfigYAML([]byte(tc.doc)),
				"viper":             CheckPlatformConfigViper(fileViper(t, "config.yaml", tc.doc)),
				"viper, plain name": CheckPlatformConfigViper(fileViper(t, "config", tc.doc)),
			} {
				if tc.spellings == nil {
					assert.NoError(t, err, path)
					continue
				}
				var target *ErrAmbiguousConfigSection
				if assert.ErrorAs(t, err, &target, path) {
					assert.Equal(t, lower, target.Section, path)
					assert.Equal(t, tc.spellings, target.Spellings, path)
					assert.Contains(t, err.Error(), tc.spellings[0], path)
				}
			}
		})
	}
}

// TestCheckPlatformConfigViper_FileGone: the spellings cannot be checked
// without the file, so its absence is an error.
func TestCheckPlatformConfigViper_FileGone(t *testing.T) {
	v := fileViper(t, "config.yaml", "hostname: cp-01\n")
	require.NoError(t, os.Remove(v.ConfigFileUsed()))
	require.ErrorIs(t, CheckPlatformConfigViper(v), os.ErrNotExist)
}

// TestCheckPlatformConfigYAML_UnreadableByViper: a document platformd could
// not load is an error, not a file without the retired key.
func TestCheckPlatformConfigYAML_UnreadableByViper(t *testing.T) {
	err := CheckPlatformConfigYAML([]byte("certificate-authority: {platform-ca: 1}\ncertificate-authority: {selected-ca: 1}\n"))
	require.ErrorAs(t, err, new(*WrappedError))
}
