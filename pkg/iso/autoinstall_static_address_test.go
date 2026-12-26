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

package iso

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// staticAddressArgs runs the static-network part of an autoinstall script,
// from the line holding from up to the one holding to, on an installer.yaml
// whose first interface has these keys. It returns the address the script
// hands to "ip addr add".
func staticAddressArgs(t *testing.T, script, from, to, keys string) string {
	t.Helper()
	start := strings.Index(script, from)
	require.GreaterOrEqual(t, start, 0, "the script has no %q", from)
	size := strings.Index(script[start:], to)
	require.GreaterOrEqual(t, size, 0, "the script has no %q after %q", to, from)

	dir := t.TempDir()
	config := filepath.Join(dir, "installer.yaml")
	require.NoError(t, os.WriteFile(config, []byte("network:\n  interfaces:\n    - name: eth0\n      type: static\n"+keys+"      ipv4-gateway: 192.0.2.1\n"), 0o600))
	calls := filepath.Join(dir, "ip-calls")
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.Mkdir(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\necho \"$*\" >> '"+calls+"'\n"), 0o755))

	block := strings.NewReplacer(
		"/media/cdrom/configs/installer.yaml", config,
		"/etc/resolv.conf", filepath.Join(dir, "resolv.conf"),
		"/dev/kmsg", "/dev/null",
	).Replace(script[start : start+size])
	// The helper counts only when the script defines it before the block.
	helper := ""
	if strings.Contains(script[:start], platformdStaticCIDRShell) {
		helper = platformdStaticCIDRShell
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "log() { :; }\nETH_IF=eth0\n"+helper+block)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)

	logged, err := os.ReadFile(calls)
	require.NoError(t, err)
	for _, line := range strings.Split(string(logged), "\n") {
		if rest, ok := strings.CutPrefix(line, "addr add "); ok {
			address, _, _ := strings.Cut(rest, " ")
			return address
		}
	}
	t.Fatalf("no \"ip addr add\" in %q", logged)
	return ""
}

// Both scripts of the live installer give the interface the address and
// prefix of installer.yaml: an ipv4-address in CIDR notation, as
// installer.InterfaceConfig documents it, or a bare one with ipv4-netmask.
func TestAutoinstallScripts_StaticAddressPrefix(t *testing.T) {
	c := NewCustomizer(validPlatformISOConfig(), logging.DefaultLogger())
	initramfs := t.TempDir()
	require.NoError(t, c.createAutoinstallOverlay(initramfs))
	wrapper, err := os.ReadFile(filepath.Join(initramfs, "overlay", "root", "run-autoinstall.sh"))
	require.NoError(t, err)

	scripts := map[string]struct{ text, from, to string }{
		"run-autoinstall.sh": {string(wrapper), "    STATIC_CONFIGURED=false\n", "    # Fall back to DHCP only if"},
		"autoinstall.sh":     {c.buildAutoinstallScript(), "INSTALLER_YAML=", "sleep 2\n"},
	}
	cases := map[string]struct{ keys, want string }{
		"CIDR address":         {"      ipv4-address: 192.0.2.10/22\n", "192.0.2.10/22"},
		"netmask /22":          {"      ipv4-address: 192.0.2.10\n      ipv4-netmask: 255.255.252.0\n", "192.0.2.10/22"},
		"netmask /17":          {"      ipv4-address: 192.0.2.10\n      ipv4-netmask: 255.255.128.0\n", "192.0.2.10/17"},
		"address alone is /24": {"      ipv4-address: 192.0.2.10\n", "192.0.2.10/24"},
	}
	for script, s := range scripts {
		for name, tc := range cases {
			t.Run(script+"/"+name, func(t *testing.T) {
				assert.Equal(t, tc.want, staticAddressArgs(t, s.text, s.from, s.to, tc.keys))
			})
		}
	}
}
