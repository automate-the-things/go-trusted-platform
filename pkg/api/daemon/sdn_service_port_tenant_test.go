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

package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func tenantCallerCtx(tenantID string) context.Context {
	return context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: tenantID})
}

// A tenant administrator must not change a host port: the call is refused
// before any OVS write, and before the port is even looked up.
func TestSDNServiceUnit_SetPortState_TenantCallerRefused(t *testing.T) {
	mockClient := NewConfigurableMockOVSClient()
	wrote := false
	mockClient.OnSetPortState(func(context.Context, string, ovs.PortState) error {
		wrote = true
		return nil
	})
	svc := newSetPortStateTestService(mockClient)
	svc.systemTenantID = "system"

	_, err := svc.SetPortState(tenantCallerCtx("tenant-a"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "down",
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.False(t, wrote, "no OVS write for a tenant caller")
}

// With no system tenant configured, every bound caller is refused.
func TestSDNServiceUnit_SetPortState_NoSystemTenantRefusesBoundCaller(t *testing.T) {
	svc := newSetPortStateTestService(NewConfigurableMockOVSClient())

	_, err := svc.SetPortState(tenantCallerCtx("tenant-a"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "up",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// The system tenant still sets host port state.
func TestSDNServiceUnit_SetPortState_SystemTenantAdmitted(t *testing.T) {
	mockClient := NewConfigurableMockOVSClient()
	wrote := false
	mockClient.OnSetPortState(func(context.Context, string, ovs.PortState) error {
		wrote = true
		return nil
	})
	svc := newSetPortStateTestService(mockClient)
	svc.systemTenantID = "system"

	_, err := svc.SetPortState(tenantCallerCtx("system"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "down",
	})
	require.NoError(t, err)
	assert.True(t, wrote)
}

// A tenant administrator holds the admin role the console flush route
// requires, but a bridge is host state no tenant owns: FlushFlows refuses
// an authenticated caller outside the system tenant before it reads or
// deletes anything (Codex P0 on #2180).
func TestSDNServiceUnit_FlushFlows_TenantAdminRefused(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	svc.systemTenantID = "system"

	_, err := svc.FlushFlows(tenantCallerCtx("tenant-a"), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, m.GetCallCount("GetFlowStats"), "no flow read for a tenant caller")
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no flush for a tenant caller")

	resp, err := svc.FlushFlows(tenantCallerCtx("system"), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no wildcard delete")
}

// The flow-statistics read crosses the same boundary: a tenant caller gets
// no counters of a host bridge's flows.
func TestSDNServiceUnit_GetFlowStats_TenantAdminRefused(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	svc.systemTenantID = "system"

	_, err := svc.GetFlowStats(tenantCallerCtx("tenant-a"), &platformv1.GetFlowStatsRequest{BridgeId: "br0", FlowId: "0x2a"})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, m.GetCallCount("GetFlowStats"), "no flow read for a tenant caller")
}

// An unbound Unix caller on a group-accessible socket carries no tenant;
// FlushFlows and GetFlowStats admit it only when its peer UID is root or
// the daemon's own account, as authorizeSystemCaller does (Codex P1 #2180).
func TestSDNServiceUnit_FlushFlows_UnboundOtherUIDRefused(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	svc.systemTenantID = "system"
	other := peercred.ContextWithUnixCredentials(context.Background(),
		peercred.UnixCredentials{PID: 1, UID: 4242424, GID: 4242424})

	_, err := svc.FlushFlows(other, &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, m.GetCallCount("GetFlowStats"), "no flow read for another UID")

	_, err = svc.GetFlowStats(other, &platformv1.GetFlowStatsRequest{BridgeId: "br0", FlowId: "0x2a"})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, m.GetCallCount("GetFlowStats"), "no flow read for another UID")

	_, err = svc.GetFlowStats(context.Background(), &platformv1.GetFlowStatsRequest{BridgeId: "br0", FlowId: "0x2a"})
	require.Error(t, err, "a caller with no credentials at all is refused")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = svc.GetFlowStats(peercred.ContextWithProcessCredentials(context.Background()),
		&platformv1.GetFlowStatsRequest{BridgeId: "br0", FlowId: "0x2a"})
	assert.NotEqual(t, codes.PermissionDenied, status.Code(err), "the daemon's own UID is admitted")
}

// withRootPeer gives an unbound test context the daemon's own peer
// credentials, as the local Unix socket does for the daemon's account, so
// the system-only SDN operations admit it.
func withRootPeer(ctx context.Context) context.Context {
	return peercred.ContextWithProcessCredentials(ctx)
}
