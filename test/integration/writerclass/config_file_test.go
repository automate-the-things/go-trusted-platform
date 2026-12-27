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

//go:build integration

// Package writerclass is the integration suite of SPEC row
// platform-writer-class: no platform object has two managers.
//
// The suite runs first on its platformd: it reads what the daemon start alone
// wrote, before any other suite creates a route, a pool, a VLAN or a zone.
//
//	make integration-test-writerclass
package writerclass

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/proxy"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/sdn"
)

const (
	// envPlatformdBinary names the platformd binary the refusal cases start.
	envPlatformdBinary = "PLATFORM_WRITERCLASS_BIN"

	// daemonConfig is the file the runner starts the shared platformd with.
	daemonConfig = "../config.yaml"

	// environmentID is sdn.environment.id of daemonConfig.
	environmentID = 4

	// refusalTimeout bounds a start that must be refused.
	refusalTimeout = 60 * time.Second

	// transportTimeout bounds the calls of one transport.
	transportTimeout = 2 * time.Minute
)

// sdnAdapters returns one SDN adapter per transport.
func sdnAdapters() []sdn.SDNTestAdapter {
	return []sdn.SDNTestAdapter{
		sdn.NewSDNCLIAdapter(),
		sdn.NewSDNRESTAdapter(),
		sdn.NewSDNGRPCAdapter(),
		sdn.NewSDNQUICAdapter(),
		sdn.NewSDNMCPAdapter(),
		sdn.NewSDNUnixAdapter(),
	}
}

// proxyAdapters returns one proxy adapter per transport.
func proxyAdapters() []proxy.ProxyCommands {
	return []proxy.ProxyCommands{
		proxy.NewCLIAdapter(),
		proxy.NewRESTAdapter(),
		proxy.NewGRPCAdapter(),
		proxy.NewQUICAdapter(),
		proxy.NewMCPAdapter(),
		proxy.NewUnixAdapter(),
	}
}

// adapter is the lifecycle both adapter families share.
type adapter interface {
	Setup(ctx context.Context) error
	Teardown() error
}

// connect sets an adapter up and registers its teardown.
func connect(t *testing.T, a adapter) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), transportTimeout)
	t.Cleanup(cancel)
	require.NoError(t, a.Setup(ctx), "Setup")
	t.Cleanup(func() {
		if err := a.Teardown(); err != nil {
			t.Logf("teardown: %v", err)
		}
	})
	return ctx
}

// TestConfigFile_WritesNoSecondManager proves the node configuration file
// manages no object the API also manages: a file that names a removed section
// is refused with the key named, a daemon started without them holds no proxy
// route, pool, VLAN or operator zone, and what the code defines (the built-in
// zones and the network plan's pools) is read-only on every transport.
//
// The parts run in order: the refused starts touch no shared state, and the
// read-only part changes nothing when it passes.
func TestConfigFile_WritesNoSecondManager(t *testing.T) {
	t.Run("RemovedSectionRefused", testRemovedSectionRefused)
	t.Run("StartWritesNothing", testStartWritesNothing)
	t.Run("BuiltInsReadOnly", testBuiltInsReadOnly)
}

// testRemovedSectionRefused starts platformd with the suite's own file plus
// one removed section. The shared daemon runs on the same file without it, so
// the section is the only reason for the refusal.
func testRemovedSectionRefused(t *testing.T) {
	binary := os.Getenv(envPlatformdBinary)
	if binary == "" {
		binary = "/tmp/platformd"
	}
	require.FileExists(t, binary, "the platformd under test")

	tests := []struct {
		key string
		add func(doc map[string]any)
	}{
		{key: "proxy", add: func(doc map[string]any) {
			doc["proxy"] = map[string]any{
				"pools": []any{map[string]any{
					"id":       "seeded",
					"backends": []any{map[string]any{"url": "https://192.0.2.10:8443"}},
				}},
			}
		}},
		{key: "sdn.ipam.pools", add: func(doc map[string]any) {
			section(t, doc, "sdn", "ipam")["pools"] = []any{
				map[string]any{"name": "seeded", "cidr": "192.0.2.0/24"},
			}
		}},
		{key: "sdn.zones", add: func(doc map[string]any) {
			section(t, doc, "sdn")["zones"] = []any{
				map[string]any{"name": "seeded", "offset": 9, "port_classes": []any{"hypervisor"}},
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			dir := t.TempDir()
			socket := filepath.Join(dir, "platformd.sock")

			ctx, cancel := context.WithTimeout(context.Background(), refusalTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "serve",
				"--config", writeConfig(t, dir, tt.add),
				"--platform-dir", dir,
				"--log-dir", filepath.Join(dir, "log"),
				"--ca-dir", filepath.Join(dir, "ca"),
				"--socket-path", socket,
				"--rest-port", "38443",
				"--grpc-port", "31443",
				"--quic-port", "39444",
				"--mcp-port", "39445",
				"--raw-so-pin", "123456",
				"--raw-pin", "123456",
			)
			output, err := cmd.CombinedOutput()

			require.NoError(t, ctx.Err(), "platformd kept running on a file that names %s:\n%s", tt.key, output)
			var exit *exec.ExitError
			require.True(t, errors.As(err, &exit), "want a refused start, got %v:\n%s", err, output)
			assert.Contains(t, string(output), "has unknown keys: "+tt.key, "the refusal names the key")
			assert.NoFileExists(t, socket, "a refused daemon serves nothing")
		})
	}
}

// section returns the mapping at path in doc.
func section(t *testing.T, doc map[string]any, path ...string) map[string]any {
	t.Helper()
	for _, name := range path {
		next, ok := doc[name].(map[string]any)
		require.True(t, ok, "%s has no section %q", daemonConfig, name)
		doc = next
	}
	return doc
}

// writeConfig writes the shared daemon's configuration, changed by add, to a
// file in dir and returns its path.
func writeConfig(t *testing.T, dir string, add func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(daemonConfig)
	require.NoError(t, err)
	doc := map[string]any{}
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	add(doc)
	raw, err = yaml.Marshal(doc)
	require.NoError(t, err)
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// builtInZones returns the names of the zones the code defines.
func builtInZones() []string {
	names := make([]string, 0, len(zone.Defaults()))
	for _, z := range zone.Defaults() {
		names = append(names, string(z.Name))
	}
	return names
}

// planPools returns the names of the pools the network plan derives.
func planPools(t *testing.T) []string {
	t.Helper()
	plan, err := netplan.New(netplan.Environment{ID: environmentID}, zone.Defaults())
	require.NoError(t, err)
	names := make([]string, 0, len(plan.Pools()))
	for _, p := range plan.Pools() {
		names = append(names, p.Name)
	}
	return names
}

// testStartWritesNothing reads the kinds the daemon start used to write from
// its file. Nothing has used this platformd before the suite.
func testStartWritesNothing(t *testing.T) {
	for _, a := range proxyAdapters() {
		t.Run("Proxy/"+a.Name(), func(t *testing.T) {
			ctx := connect(t, a)
			routes, _, err := a.ListRoutes(ctx)
			require.NoError(t, err)
			assert.Empty(t, routes, "proxy routes")
			pools, _, err := a.ListPools(ctx)
			require.NoError(t, err)
			assert.Empty(t, pools, "proxy pools")
		})
	}

	for _, a := range sdnAdapters() {
		t.Run("SDN/"+a.Name(), func(t *testing.T) {
			ctx := connect(t, a)
			assertOnlyBuiltIns(ctx, t, a)
		})
	}

	t.Run("VLANs", func(t *testing.T) {
		a := sdn.NewGRPCAdapter()
		ctx := connect(t, a)
		bridges, err := a.BridgeList(ctx, sdn.BridgeListOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, bridges.Bridges, "the runner creates the bridge VLANs were seeded on")
		for _, b := range bridges.Bridges {
			vlans, err := a.VLANList(ctx, sdn.VLANListOptions{BridgeID: b.BridgeID})
			require.NoError(t, err, "bridge %s", b.Name)
			assert.Empty(t, vlans.VLANs, "VLANs on bridge %s", b.Name)
		}
	})
}

// assertOnlyBuiltIns checks that the zones and the IPAM pools are the ones the
// code defines, and no others.
func assertOnlyBuiltIns(ctx context.Context, t *testing.T, a sdn.SDNTestAdapter) {
	t.Helper()
	zones, err := a.ListZones(ctx, "")
	require.NoError(t, err)
	zoneNames := make([]string, 0, len(zones.Zones))
	for _, z := range zones.Zones {
		zoneNames = append(zoneNames, z.Name)
	}
	assert.ElementsMatch(t, builtInZones(), zoneNames, "zones")

	pools, err := a.ListPools(ctx, "")
	require.NoError(t, err)
	poolNames := make([]string, 0, len(pools.Pools))
	for _, p := range pools.Pools {
		poolNames = append(poolNames, p.Name)
	}
	assert.ElementsMatch(t, planPools(t), poolNames, "IPAM pools")
}

// testBuiltInsReadOnly drives an update and a delete of every built-in zone
// and every pool of the network plan on every transport. Each is refused as
// read-only, and all of them are still served afterwards.
func testBuiltInsReadOnly(t *testing.T) {
	for _, a := range sdnAdapters() {
		t.Run(a.Name(), func(t *testing.T) {
			ctx := connect(t, a)

			zones, err := a.ListZones(ctx, "")
			require.NoError(t, err)
			require.NotEmpty(t, zones.Zones)
			for _, z := range zones.Zones {
				_, err := a.UpdateZone(ctx, z.Name, sdn.ZoneUpdateRequest{ZoneSpec: sdn.ZoneSpec{
					Offset:      z.Offset,
					PortClasses: z.PortClasses,
					Isolate:     !z.Isolate,
				}})
				assert.ErrorContains(t, err, "read-only", "update zone %s", z.Name)
				_, err = a.DeleteZone(ctx, z.Name)
				assert.ErrorContains(t, err, "read-only", "delete zone %s", z.Name)
			}

			pools, err := a.ListPools(ctx, "")
			require.NoError(t, err)
			require.NotEmpty(t, pools.Pools)
			for _, p := range pools.Pools {
				_, err := a.UpdatePool(ctx, p.ID, sdn.IPAMPoolUpdateRequest{Name: p.Name, Description: "changed by a client"})
				assert.ErrorContains(t, err, "read-only", "update pool %s", p.Name)
				err = a.DeletePool(ctx, p.ID)
				assert.ErrorContains(t, err, "read-only", "delete pool %s", p.Name)
			}

			after, err := a.ListZones(ctx, "")
			require.NoError(t, err)
			assert.ElementsMatch(t, zones.Zones, after.Zones, "the zones are unchanged")
			assertOnlyBuiltIns(ctx, t, a)
		})
	}
}
