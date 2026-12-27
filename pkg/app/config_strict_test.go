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

// TestCheckPlatformConfig_APIObjectSections: the sections that once wrote
// objects the API owns are refused on both loader paths with the key named,
// however little they hold (SPEC row platform-writer-class).
func TestCheckPlatformConfig_APIObjectSections(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		path string
		line int // 0: accepted
	}{
		{name: "proxy", doc: "hostname: cp-01\nproxy:\n  routes: [{id: web, path-prefix: /, pool: web}]\n", path: "proxy", line: 2},
		{name: "proxy defaults alone", doc: "proxy:\n  defaults: {backend-zone: trusted}\n", path: "proxy", line: 1},
		{name: "proxy in another case", doc: "Proxy:\n  pools: []\n", path: "proxy", line: 1},
		{name: "empty proxy", doc: "proxy: {}\n", path: "proxy", line: 1},
		{name: "null proxy", doc: "proxy:\n", path: "proxy", line: 1},
		{name: "ipam pools", doc: "sdn:\n  ipam:\n    backend: memory\n    pools: [{name: vms, cidr: 192.0.2.0/24}]\n", path: "sdn.ipam.pools", line: 4},
		{name: "empty ipam pools", doc: "sdn:\n  ipam:\n    pools: []\n", path: "sdn.ipam.pools", line: 3},
		{name: "null ipam pools", doc: "sdn:\n  ipam:\n    backend: memory\n    pools:\n", path: "sdn.ipam.pools", line: 4},
		{name: "zones", doc: "sdn:\n  zones: [{name: lab, offset: 9}]\n", path: "sdn.zones", line: 2},
		{name: "empty zones", doc: "sdn:\n  zones: []\n", path: "sdn.zones", line: 2},

		{name: "proxy key of another section", doc: "webservice:\n  proxy: 1\n"},
		{name: "longer key", doc: "proxy-protocol: 1\n"},
		{name: "ipam without pools", doc: "sdn:\n  ipam: {backend: memory}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yamlErr := CheckPlatformConfigYAML([]byte(tc.doc))
			viperErr := CheckPlatformConfigViper(platformViper(t, tc.doc))
			if tc.line == 0 {
				require.NoError(t, yamlErr)
				require.NoError(t, viperErr)
				return
			}
			assert.Equal(t, []string{tc.path}, unknownPaths(t, viperErr))
			assert.Equal(t, []string{tc.path}, unknownPaths(t, yamlErr))
			var target *config.ErrUnknownConfigKeys
			require.ErrorAs(t, yamlErr, &target)
			assert.Equal(t, tc.line, target.Keys[0].Line)
		})
	}
}

// TestCheckPlatformConfigYAML_UnreadableByViper: a document platformd could
// not load is an error, not a file without the retired key.
func TestCheckPlatformConfigYAML_UnreadableByViper(t *testing.T) {
	err := CheckPlatformConfigYAML([]byte("certificate-authority: {platform-ca: 1}\ncertificate-authority: {selected-ca: 1}\n"))
	require.ErrorAs(t, err, new(*WrappedError))
}
