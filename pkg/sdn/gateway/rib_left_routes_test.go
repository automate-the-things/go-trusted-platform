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

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

type ribRecordEntry struct {
	Phase        string `json:"phase"`
	AnchorUsec   int64  `json:"anchor_usec"`
	DeadlineUsec int64  `json:"deadline_usec"`
}

func readRIBRecord(t *testing.T, path string) map[rib.Producer]ribRecordEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var record struct {
		Entries map[rib.Producer]ribRecordEntry `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(data, &record))
	return record.Entries
}

// leftRoutesGateway is a gateway whose kernel holds, or does not hold, what a
// predecessor's rib left.
func leftRoutesGateway(t *testing.T, cfg *GatewayConfig, left bool) *Gateway {
	t.Helper()
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	gw.findLeftRoutes = func() (bool, error) { return left, nil }
	return gw
}

// A gateway without a route producer takes over what its predecessor's rib
// left: every producer is lost from the start on, an entry already lost keeps
// its deadline over each start, and the removal ends with the gateway.
func TestGateway_LeftRoutesHaveADeadlineWithoutAProducer(t *testing.T) {
	for name, supervisor := range map[string]ServiceSupervisor{"one process": nil, "supervisor": newFakeSupervisor()} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "run", "record.json")
			cfg := baseGatewayConfig("left-gw")
			cfg.Supervisor = supervisor
			cfg.Host = &HostRuntime{RIBRecord: path}
			require.NotContains(t, cfg.EnabledServices(), ServiceRIB)

			gw := leftRoutesGateway(t, cfg, true)
			require.NoError(t, gw.Start(context.Background()))
			require.NotNil(t, gw.leftRoutes)
			assert.NotContains(t, gw.ActiveServices(), ServiceRIB)
			first := readRIBRecord(t, path)
			require.Len(t, first, 2)
			for _, producer := range []rib.Producer{rib.BGP, rib.Tunnels} {
				e := first[producer]
				assert.Equal(t, "lost", e.Phase, producer)
				assert.Equal(t, rib.DefaultRestartTime.Microseconds(), e.DeadlineUsec-e.AnchorUsec, producer)
			}
			owner := gw.leftRoutes
			require.NoError(t, gw.Stop(context.Background()))
			assert.Nil(t, gw.leftRoutes)
			require.ErrorIs(t, owner.Register(rib.Tunnels), rib.ErrNotStarted)

			again := leftRoutesGateway(t, cfg, true)
			require.NoError(t, again.Start(context.Background()))
			require.NoError(t, again.Stop(context.Background()))
			assert.Equal(t, first, readRIBRecord(t, path), "a start extends no deadline")
		})
	}
}

// Where the kernel holds nothing of rib, where the rib service runs, and in a
// child, the start runs no rib for left routes and writes no record.
func TestGateway_NoRIBForLeftRoutes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		left   bool
		change func(*GatewayConfig)
	}{
		{"nothing left", false, func(*GatewayConfig) {}},
		{"a child", true, func(cfg *GatewayConfig) { cfg.HostedServices = []string{ServiceNAT} }},
		{"rib is supervised", true, func(cfg *GatewayConfig) {
			cfg.Supervisor = newFakeSupervisor()
			cfg.Tunnels = []TunnelConfig{{Name: "gre1", Type: "gre", Local: "192.0.2.1", Remote: "198.51.100.1", TunnelIP: "203.0.113.1/30"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "record.json")
			cfg := baseGatewayConfig("no-left-gw")
			cfg.Host = &HostRuntime{RIBRecord: path}
			tc.change(cfg)
			gw := leftRoutesGateway(t, cfg, tc.left)
			require.NoError(t, gw.Start(context.Background()))
			assert.Nil(t, gw.leftRoutes)
			assert.NoFileExists(t, path)
			require.NoError(t, gw.Stop(context.Background()))
		})
	}
}

// The gateway starts when the kernel does not list its routes: it uses none
// of rib's.
func TestGateway_LeftRoutesNotListed(t *testing.T) {
	gw := leftRoutesGateway(t, baseGatewayConfig("unlisted-gw"), false)
	gw.findLeftRoutes = func() (bool, error) { return false, errors.New("no netlink") }
	require.NoError(t, gw.Start(context.Background()))
	assert.Nil(t, gw.leftRoutes)
	require.NoError(t, gw.Stop(context.Background()))
}

// A record that cannot be read fails the start, as it fails the rib service,
// and a start that fails later leaves no rib running.
func TestGateway_LeftRoutesEndWithAFailedStart(t *testing.T) {
	var failed *ErrStartupFailed

	cfg := baseGatewayConfig("bad-record-gw")
	cfg.Host = &HostRuntime{RIBRecord: t.TempDir()}
	gw := leftRoutesGateway(t, cfg, true)
	require.ErrorAs(t, gw.Start(context.Background()), &failed)
	assert.Equal(t, "route-sweep", failed.Phase)
	assert.Nil(t, gw.leftRoutes)

	cfg = baseGatewayConfig("failed-gw")
	cfg.Host = &HostRuntime{RIBRecord: filepath.Join(t.TempDir(), "record.json")}
	gw = leftRoutesGateway(t, cfg, true)
	require.NoError(t, gw.RegisterServiceHandler(&refusedServiceHandler{name: "refused", reason: "test"}))
	require.ErrorAs(t, gw.Start(context.Background()), &failed)
	assert.Equal(t, "service-start", failed.Phase)
	assert.FileExists(t, cfg.Host.RIBRecord)
	assert.Nil(t, gw.leftRoutes)
}
