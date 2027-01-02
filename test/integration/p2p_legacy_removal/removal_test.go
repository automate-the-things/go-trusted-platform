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

// Package p2p_legacy_removal is the integration suite of SPEC row
// p2p-legacy-removal: the DHT IPAM backend and the gateway's self-reported
// reputation, age and uptime gate are gone, on every transport.
package p2p_legacy_removal

import (
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/dhcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/commands"
	gen "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// removedGateNames are the names the gate went by: the Go fields, and the
// json, yaml and codec keys on the wire and in config.
var removedGateNames = []string{
	"reputation", "minreputation", "min-reputation", "min_reputation",
	"minagedays", "min-age-days", "min_age_days",
	"minuptimepct", "min-uptime-pct", "min_uptime_pct",
}

// gateFieldsIn walks t's struct fields, nested structs included, and returns
// every field whose Go name or json, yaml or codec key is a removed gate name.
func gateFieldsIn(t reflect.Type, seen map[reflect.Type]bool) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return nil
	}
	seen[t] = true
	var found []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		names := []string{strings.ToLower(f.Name)}
		for _, key := range []string{"json", "yaml", "codec", "protobuf"} {
			tag := f.Tag.Get(key)
			for _, part := range strings.Split(tag, ",") {
				part = strings.TrimPrefix(part, "name=")
				names = append(names, strings.ToLower(part))
			}
		}
		for _, n := range names {
			for _, gone := range removedGateNames {
				if n == gone {
					found = append(found, t.Name()+"."+f.Name)
				}
			}
		}
		if f.IsExported() {
			found = append(found, gateFieldsIn(f.Type, seen)...)
		}
	}
	return found
}

// TestGatewayStatusCarriesNoReputationOnAnyTransport: the status a gateway
// reports has no self-reported reputation on gRPC (the generated message and
// its descriptor), REST, the QUIC wire types, or the gateway's own types, and
// the gateway config has no reputation, age or uptime gate. The MCP tools
// serialize the daemon's own status view, an unexported type: its JSON keys
// are checked in pkg/api/daemon
// (TestGatewayStatusTools_SerializedResultCarriesNoRemovedGate).
func TestGatewayStatusCarriesNoReputationOnAnyTransport(t *testing.T) {
	desc := (&gen.GatewayStatus{}).ProtoReflect().Descriptor()
	assert.Nil(t, desc.Fields().ByName("reputation"), "gRPC GatewayStatus still has a reputation field")
	assert.True(t, desc.ReservedNames().Has("reputation"), "the reputation name is reserved so it is never reused")
	assert.True(t, desc.ReservedRanges().Has(5), "field number 5 is reserved so it is never reused")

	for name, typ := range map[string]reflect.Type{
		"gRPC gen.GatewayStatus":              reflect.TypeOf(gen.GatewayStatus{}),
		"REST rest.GatewayStatusResponse":     reflect.TypeOf(rest.GatewayStatusResponse{}),
		"QUIC quicwire.GatewayStatusInfo":     reflect.TypeOf(quicwire.GatewayStatusInfo{}),
		"QUIC quicwire.GatewayStatusResponse": reflect.TypeOf(quicwire.GatewayStatusResponse{}),
		"gateway.GatewayStatus":               reflect.TypeOf(gateway.GatewayStatus{}),
		"gateway.GatewayNode":                 reflect.TypeOf(gateway.GatewayNode{}),
		"gateway.GatewayConfig":               reflect.TypeOf(gateway.GatewayConfig{}),
	} {
		assert.Empty(t, gateFieldsIn(typ, map[reflect.Type]bool{}), "%s still carries the removed gate", name)
	}

	raw, err := json.Marshal(rest.GatewayStatusResponse{ID: "gw-1", UptimeSeconds: 42, Healthy: true})
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(raw, &fields))
	assert.Contains(t, fields, "uptime_seconds")
	assert.NotContains(t, fields, "reputation")
}

// TestGatewayNodeCarriesNoSelfReportedAgeOrUptime: the node's former Age and
// Uptime fields, which the MinAgeDays and MinUptimePct gate read, are gone
// under every name. The check is scoped to GatewayNode: the elapsed uptime a
// running gateway reports, GatewayStatus.Uptime, is legitimate and stays.
func TestGatewayNodeCarriesNoSelfReportedAgeOrUptime(t *testing.T) {
	node := reflect.TypeOf(gateway.GatewayNode{})
	for i := 0; i < node.NumField(); i++ {
		f := node.Field(i)
		names := []string{strings.ToLower(f.Name)}
		for _, key := range []string{"json", "yaml", "codec"} {
			name, _, _ := strings.Cut(f.Tag.Get(key), ",")
			names = append(names, strings.ToLower(name))
		}
		for _, n := range names {
			assert.NotContains(t, []string{"age", "uptime"}, n,
				"gateway.GatewayNode.%s brings back the self-reported %s", f.Name, n)
		}
	}
	_, hasAge := node.FieldByName("Age")
	assert.False(t, hasAge, "gateway.GatewayNode still has Age")
	_, hasUptime := node.FieldByName("Uptime")
	assert.False(t, hasUptime, "gateway.GatewayNode still has Uptime")

	status := reflect.TypeOf(gateway.GatewayStatus{})
	uptime, ok := status.FieldByName("Uptime")
	require.True(t, ok, "gateway.GatewayStatus keeps the elapsed uptime of a running gateway")
	assert.Equal(t, reflect.TypeOf(time.Duration(0)), uptime.Type)
}

// TestGatewayStartsWithoutSelfReportedMetrics: a gateway starts with no
// reputation, age or uptime set, and a config that still names the old gate
// keys loads through gatewayd's loader without it (the keys no longer map to
// anything), and the gateway built from that load starts under its ID.
func TestGatewayStartsWithoutSelfReportedMetrics(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("gateway:\n"+
		"  enabled: true\n  id: gw-legacy\n  node-id: 7\n"+
		"  min-reputation: 0.85\n  min-age-days: 180\n  min-uptime-pct: 95\n")))
	loaded, err := commands.LoadServeConfig(v)
	require.NoError(t, err, "gatewayd loads a deployed config that still names the removed gate keys")
	require.NotNil(t, loaded.Gateway)
	assert.Equal(t, "gw-legacy", loaded.Gateway.ID)
	assert.Equal(t, uint64(7), uint64(loaded.Gateway.NodeID))
	assert.Empty(t, gateFieldsIn(reflect.TypeOf(*loaded.Gateway), map[reflect.Type]bool{}))

	gw, err := gateway.NewGateway(loaded.Gateway)
	require.NoError(t, err)
	assert.Equal(t, "gw-legacy", gw.GetConfig().ID)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, gw.Start(ctx), "a fresh gateway starts: no age or uptime gate holds it back")
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	assert.True(t, gw.IsRunning())
}

// TestEdgeP2PSettingRefused: the edge section has no p2p setting, and a
// gatewayd config that still names it fails the load instead of running
// without it.
func TestEdgeP2PSettingRefused(t *testing.T) {
	_, has := reflect.TypeOf(gateway.EdgeConfig{}).FieldByName("P2PEnabled")
	assert.False(t, has, "gateway.EdgeConfig still has P2PEnabled")

	for _, value := range []string{" true", " null", ""} {
		t.Run("value="+value, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("gateway:\n  enabled: true\n  edge:\n    p2p:"+value+"\n")))
			_, err := commands.LoadServeConfig(v)
			var unknown *config.ErrUnknownConfigKeys
			require.ErrorAs(t, err, &unknown)
			require.Len(t, unknown.Keys, 1)
			assert.Equal(t, "gateway.edge.p2p", unknown.Keys[0].Path)
		})
	}
}

// TestDHTIPAMBackendRefused: the dht IPAM backend name is gone; a DHCP server
// config naming it is refused as an invalid backend, while the two backends
// that remain validate.
func TestDHTIPAMBackendRefused(t *testing.T) {
	cfg := func(backend string) *dhcp.ServerConfig {
		return &dhcp.ServerConfig{
			Interfaces: []dhcp.InterfaceConfig{{
				Name: "eth0", Address: netip.MustParseAddr("192.0.2.1"), PoolID: "pool-1",
			}},
			IPAMBackend: backend,
		}
	}
	require.ErrorIs(t, cfg("dht").Validate(), dhcp.ErrIPAMBackendInvalid)
	require.NoError(t, cfg(dhcp.IPAMBackendMemory).Validate())
	require.NoError(t, cfg(dhcp.IPAMBackendQuicBaaS).Validate())
}
