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

package cluster

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testTenantKey is a test-local context key standing in for any
// caller-supplied tenant selector.
type testTenantKey struct{}

// tenantFields returns the path of every field of t (recursing through
// embedded structs) whose name or json tag names a tenant.
func tenantFields(t reflect.Type, prefix string) []string {
	var found []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		path := prefix + f.Name
		tag := f.Tag.Get("json")
		if strings.Contains(strings.ToLower(f.Name), "tenant") ||
			strings.Contains(strings.ToLower(tag), "tenant") {
			found = append(found, path)
		}
		ft := f.Type
		for ft.Kind() == reflect.Ptr {
			ft = ft.Elem()
		}
		if f.Anonymous && ft.Kind() == reflect.Struct {
			found = append(found, tenantFields(ft, path+".")...)
		}
	}
	return found
}

// TestSDNClusterState_IsSystemTenant pins ruling 1873: SDN cluster state is
// system-tenant infrastructure, so no state type carries a tenant field.
func TestSDNClusterState_IsSystemTenant(t *testing.T) {
	types := []any{BridgeState{}, PortState{}, FlowState{}, VLANState{}}
	for _, v := range types {
		rt := reflect.TypeOf(v)
		t.Run(rt.Name(), func(t *testing.T) {
			assert.Empty(t, tenantFields(rt, rt.Name()+"."),
				"%s is system-tenant state and must carry no tenant field", rt.Name())
		})
	}
}

// TestSDNClusterState_CallerContextSelectsNoTenant pins that a value the
// caller puts in its context never selects which SDN records it sees: every
// caller reads the one system-tenant record set.
func TestSDNClusterState_CallerContextSelectsNoTenant(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	defer mock.Stop(context.Background())

	sm := NewQuicBaaSStateManager(mock, logging.DefaultLogger(),
		WithStateManagerTimeout(5*time.Second))

	writeCtx := context.WithValue(context.Background(), testTenantKey{}, "acme")
	require.NoError(t, sm.CreateBridge(writeCtx, &BridgeState{ID: "br-sys", Name: "br-sys"}))
	require.NoError(t, sm.CreatePort(writeCtx, &PortState{ID: "port-sys", Name: "eth0", BridgeID: "br-sys"}))
	require.NoError(t, sm.CreateVLAN(writeCtx, &VLANState{ID: 200, Name: "infra"}))

	readers := map[string]context.Context{
		"background": context.Background(),
		"other":      context.WithValue(context.Background(), testTenantKey{}, "other"),
	}
	for name, ctx := range readers {
		t.Run(name, func(t *testing.T) {
			bridge, err := sm.GetBridge(ctx, "br-sys")
			require.NoError(t, err)
			assert.Equal(t, "br-sys", bridge.Name)

			port, err := sm.GetPort(ctx, "port-sys")
			require.NoError(t, err)
			assert.Equal(t, "eth0", port.Name)
			assert.Equal(t, "br-sys", port.BridgeID)

			vlan, err := sm.GetVLAN(ctx, 200)
			require.NoError(t, err)
			assert.Equal(t, "infra", vlan.Name)

			bridges, err := sm.ListBridges(ctx)
			require.NoError(t, err)
			assert.Len(t, bridges, 1)

			ports, err := sm.ListPorts(ctx, "br-sys")
			require.NoError(t, err)
			assert.Len(t, ports, 1)

			vlans, err := sm.ListVLANs(ctx)
			require.NoError(t, err)
			assert.Len(t, vlans, 1)
		})
	}
}
