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

package installer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConfigureDNSWithDnsmasq_InstallsTheInitScript runs the UpstreamDNS path
// with every host command faked. The path enables the dnsmasq service, so it
// must install the package that carries the service's init script.
func TestConfigureDNSWithDnsmasq_InstallsTheInitScript(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "chroot.log")
	for name, body := range map[string]string{
		"chroot":     "echo \"$@\" >> '" + log + "'",
		"mount":      "exit 0",
		"mountpoint": "exit 1", // nothing is mounted, so nothing is unmounted
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	}
	t.Setenv("PATH", bin)

	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))

	ai := &alpineInstaller{logger: createTestLogger(), config: &OSConfig{OS: OSAlpine}}
	require.NoError(t, ai.configureDNSWithDnsmasq(context.Background(), root, &DNSConfig{UpstreamDNS: "192.0.2.53#5353"}))

	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	var installed []string
	for line := range strings.Lines(string(calls)) {
		if strings.Contains(line, " apk add ") {
			installed = strings.Fields(line)
		}
	}
	assert.Contains(t, installed, "dnsmasq")
	assert.Contains(t, installed, "dnsmasq-openrc")
	assert.Contains(t, string(calls), "rc-update add dnsmasq default")
}
