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
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newPolicyFlowsService(t *testing.T) (*SDNService, *ConfigurableMockOVSClient) {
	t.Helper()
	mockClient := NewConfigurableMockOVSClient()
	// An empty bridge unless a test installs flows: the mock's default
	// GetFlowStats row is no flow a switch renders.
	mockClient.OnGetFlowStats(func(context.Context, string, string) ([]*ovs.Flow, error) { return nil, nil })
	svc := newTestSDNService(mockClient)
	svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
	return svc, mockClient
}

// A policy whose name equals another policy's ID never shadows it: Get and
// Delete resolve the exact ID first, so deleting "alpha" removes the policy
// with that ID and leaves the one named "alpha" with its rules.
func TestSDNService_PolicyIDWinsOverNameCollision(t *testing.T) {
	for i := 0; i < 50; i++ { // map iteration order is random
		svc, _ := newPolicyFlowsService(t)
		betaRules := []*platformv1.PolicyRule{{RuleId: "keep-me", Priority: 7}}
		svc.policies = map[string]*policyResource{
			"alpha": {id: "alpha", name: "first", policyType: "acl"},
			"beta":  {id: "beta", name: "alpha", policyType: "acl", rules: betaRules},
		}

		got, err := svc.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.Equal(t, "alpha", got.GetPolicy().GetId())

		_, err = svc.DeletePolicy(context.Background(), &platformv1.DeletePolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.NotContains(t, svc.policies, "alpha")
		require.Contains(t, svc.policies, "beta")
		require.Equal(t, betaRules, svc.policies["beta"].rules)

		// With the ID gone, the name resolves to the remaining policy.
		got, err = svc.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.Equal(t, "beta", got.GetPolicy().GetId())
	}
}

func applyACLPolicy(t *testing.T, svc *SDNService) string {
	t.Helper()
	resp, err := svc.ApplyPolicy(context.Background(), &platformv1.ApplyPolicyRequest{Config: &platformv1.PolicyConfig{
		Name:     "web",
		Type:     platformv1.PolicyType_POLICY_TYPE_ACL,
		Priority: 100,
		Rules: []*platformv1.PolicyRule{
			{RuleId: "r1", Priority: 100, Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_ALLOW},
			{RuleId: "r2", Priority: 90, Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY},
		},
		Targets: []*platformv1.PolicyTarget{{Type: platformv1.PolicyTargetType_POLICY_TARGET_TYPE_BRIDGE, Id: "br0"}},
	}})
	require.NoError(t, err)
	return resp.GetPolicy().GetId()
}

// A flush would remove an ACTIVE policy's flows and leave it unenforced
// (#1955): FlushFlows refuses a bridge that carries policy flows, like
// DeleteFlow refuses a policy-owned cookie, until DeletePolicy withdraws it.
// After a daemon restart s.policies is empty while OVS keeps the policy's
// flows: FlushFlows reads the bridge's installed flows and refuses while any
// carries the policy cookie namespace (Codex round 1 on #2553).
func TestSDNService_FlushFlows_FlushesNonPolicyFlows(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	m.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
		return []*ovs.Flow{
			{Cookie: "0x0", Table: 0, Priority: 0, Actions: "NORMAL"},
			{Cookie: "0x1234", Table: 1, Priority: 10},
			{Cookie: "0x1234", Table: 1, Priority: 20},
		}, nil
	})
	var deleted []uint64
	m.OnDeleteFlowsByCookie(func(ctx context.Context, bridgeName string, cookie, cookieMask uint64) error {
		assert.Equal(t, "br0", bridgeName)
		assert.Equal(t, ^uint64(0), cookieMask, "only the exact checked cookie is deleted")
		deleted = append(deleted, cookie)
		return nil
	})

	resp, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), resp.GetDeletedCount())
	// A wildcard delete would also erase rules another writer (gatewayd)
	// installs between the check and the delete (Codex P0 on #2180).
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no wildcard delete")
	assert.Equal(t, []uint64{0x1234}, deleted, "each checked cookie once, never cookie 0")
}

// AddFlow stamps its flows with the API owner prefix (0xA9F1); those are
// the console's own flows, so a flush after AddFlow deletes them by exact
// cookie instead of refusing them as another controller's (Codex P1 #2180).
func TestFlushFlows_FlushesFlowsAddFlowCreated(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	var added uint64
	m.OnAddFlow(func(_ context.Context, _ string, flow *ovs.FlowMod) error {
		v, perr := strconv.ParseUint(strings.TrimPrefix(flow.Cookie, "0x"), 16, 64)
		added = v
		return perr
	})
	_, err := svc.AddFlow(withRootPeer(context.Background()), &platformv1.AddFlowRequest{
		Config: &platformv1.FlowConfig{BridgeId: "br0", Priority: 10},
	})
	require.NoError(t, err)
	require.Equal(t, ovs.APIFlowCookieOwner, added&(0xFFFF<<48), "AddFlow cookie carries the API owner prefix")

	m.OnGetFlowStats(func(context.Context, string, string) ([]*ovs.Flow, error) {
		return []*ovs.Flow{{Cookie: fmt.Sprintf("0x%x", added), Table: 0, Priority: 10}}, nil
	})
	var deleted []uint64
	m.OnDeleteFlowsByCookie(func(_ context.Context, _ string, cookie, mask uint64) error {
		assert.Equal(t, ^uint64(0), mask)
		deleted = append(deleted, cookie)
		return nil
	})
	resp, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), resp.GetDeletedCount())
	assert.Equal(t, []uint64{added}, deleted)
}

// TestFlushFlows_RefusesLivePolicyCookieAfterRestart covers F3: after a
// daemon restart s.policies is empty, so the guard must read the live flow
// cookies, not only the in-memory policy map.
func TestFlushFlows_RefusesLivePolicyCookieAfterRestart(t *testing.T) {
	t.Run("live policy cookie refuses", func(t *testing.T) {
		svc, m := newPolicyFlowsService(t)
		m.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{
				{Cookie: "0x0", Table: 0, Priority: 0},
				{Cookie: fmt.Sprintf("0x%x", policyFlowCookie("p1", 0)), Table: 0, Priority: 100},
			}, nil
		})

		_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.Contains(t, err.Error(), "br0")
		assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
	})

	t.Run("ownerless cookie still flushes", func(t *testing.T) {
		svc, m := newPolicyFlowsService(t)
		m.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{
				{Cookie: "0x77", Table: 0, Priority: 100},
			}, nil
		})

		resp, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.NoError(t, err)
		assert.Equal(t, uint32(1), resp.GetDeletedCount())
		assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no wildcard delete")
		assert.Equal(t, 1, m.GetCallCount("DeleteFlowsByCookie"))
	})
}

// TestFlushFlows_RefusesControllerOwnedFlows: the console flush must not
// erase flows another controller owns. A gateway firewall flow (0xF1BE
// family) and a policy-engine port hold carry a non-zero owner in the
// cookie's high 32 bits, so the flush is refused and nothing is deleted.
func TestFlushFlows_RefusesControllerOwnedFlows(t *testing.T) {
	for name, cookie := range map[string]string{
		"gateway firewall flow":    fmt.Sprintf("0x%x", uint64(0xF1BE000100000000)|0x2a),
		"policy-engine port hold":  "0x0400000000000000",
		"policy-engine quarantine": "0xF1BE000900000000",
	} {
		t.Run(name, func(t *testing.T) {
			svc, m := newPolicyFlowsService(t)
			m.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
				return []*ovs.Flow{
					{Cookie: "0x0", Table: 0, Priority: 0},
					{Cookie: cookie, Table: 0, Priority: 100},
				}, nil
			})

			_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
			require.Error(t, err)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Contains(t, err.Error(), cookie)
			assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
		})
	}
}

// TestFlushFlows_RefusesUnmarkedRules: ZoneFlowManager installs its template
// and inter-zone rules with a zero cookie (the provisioning default drop in
// pkg/sdn/policy/zoneflows/generators.go), outside s.policies, so the
// owner-cookie checks pass them. A flush would remove zone enforcement while
// the zone manager still records the port as assigned: any zero-cookie rule
// but the bridge's own priority-0 NORMAL flow refuses it (Codex P0 on #2180).
func TestFlushFlows_RefusesUnmarkedRules(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	m.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
		return []*ovs.Flow{
			{Cookie: "0x0", Table: 0, Priority: 0, Actions: "NORMAL"},
			{Cookie: "0x0", Table: 0, Priority: 100, Match: "in_port=3", Actions: "drop"},
		}, nil
	})

	_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
}

// TestFlushFlows_DefaultFlowNeedsReadableNormal: ListFlows renders neither
// match nor actions, so a zero-cookie table-0 priority-0 DROP or table
// handoff looked like the default NORMAL flow. FlushFlows reads the flows
// with GetFlowStats and admits only a positively identified match-all
// NORMAL rule (Codex P1 on #2180).
func TestFlushFlows_DefaultFlowNeedsReadableNormal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		match   string
		actions string
		ok      bool
	}{
		{name: "normal", actions: "normal", ok: true},
		{name: "unreadable action", actions: ""},
		{name: "drop", actions: "drop"},
		{name: "table handoff", actions: "goto_table:1"},
		{name: "matching normal", match: "in_port=1", actions: "normal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, m := newPolicyFlowsService(t)
			m.OnGetFlowStats(func(ctx context.Context, bridgeName string, match string) ([]*ovs.Flow, error) {
				assert.Empty(t, match, "every flow of the bridge is read")
				return []*ovs.Flow{
					{Cookie: "0x0", Table: 0, Priority: 0, Match: tc.match, Actions: tc.actions},
				}, nil
			})

			_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
			assert.Equal(t, 1, m.GetCallCount("GetFlowStats"), "flows are read with their match and actions")
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Zero(t, m.GetCallCount("DeleteFlowsByCookie"))
		})
	}
}

// TestFlushFlows_RefusesZoneEnforcementBridge: the bridge the zone flow
// manager enforces on is refused whatever it carries now: the manager
// installs its rules there on the next port assignment.
func TestFlushFlows_RefusesZoneEnforcementBridge(t *testing.T) {
	mockClient := NewConfigurableMockOVSClient()
	svc := newTestSDNService(mockClient)
	WithZoneEnforcementBridge("br0")(svc)
	svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
	mockClient.OnGetFlowStats(func(ctx context.Context, bridgeName, _ string) ([]*ovs.Flow, error) {
		return []*ovs.Flow{{Cookie: "0x0", Table: 0, Priority: 0, Actions: "NORMAL"}}, nil
	})

	_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Zero(t, mockClient.GetCallCount("DeleteAllFlows"))
}

// A flush deletes only the flows it observed, by exact cookie: a gateway
// flow installed between the list and the delete survives (no wildcard).
// A bridge shared with gatewayd carries its pipeline, firewall and NAT flows
// under the 0xF1BE owner prefix; gatewayd does not reinstall flows a flush
// removes, so FlushFlows refuses the bridge (Codex round 5 on #2553).
// The SDN policy engine installs port admission and zone matrix rules with
// cookie zero on its bridge: a flush there would remove them while the
// engine keeps its port state, so FlushFlows refuses that bridge. Another
// bridge with the same flows is flushed.
func TestSDNServiceUnit_FlushFlowsRejectsTable(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	_, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_1})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Zero(t, m.GetCallCount("GetFlowStats"))
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))

	resp, err := svc.FlushFlows(withRootPeer(context.Background()), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no wildcard delete")
}

// FlushFlows refuses a bridge that carries an ACTIVE policy's flows until
// DeletePolicy withdraws it (#1955).
func TestSDNService_FlushFlows_RefusesPolicyOwnedBridge(t *testing.T) {
	m := NewConfigurableMockOVSClient()
	fs := newFakeSwitch(m)
	m.OnAddFlow(func(ctx context.Context, bridgeName string, flow *ovs.FlowMod) error {
		fs.add(t, bridgeName, flow)
		return nil
	})
	m.OnDeleteAllFlows(func(ctx context.Context, bridgeName string) error {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		fs.rules = make(map[string]uint64)
		return nil
	})
	m.OnGetFlowStats(func(context.Context, string, string) ([]*ovs.Flow, error) { return nil, nil })
	svc := newDeleteCleanupSDNService(t, m)
	ctx := context.Background()
	const id = "a"
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: id, Config: vlanPolicyConfig("pa", 10)})
	require.NoError(t, err)
	installed := len(fs.snapshot())
	require.NotZero(t, installed)

	_, err = svc.FlushFlows(withRootPeer(ctx), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "DeletePolicy")
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
	assert.Len(t, fs.snapshot(), installed, "the policy's flows must stay installed")

	got, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: id})
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ACTIVE, got.GetPolicy().GetStatus())

	_, err = svc.DeletePolicy(ctx, &platformv1.DeletePolicyRequest{PolicyId: id})
	require.NoError(t, err)
	resp, err := svc.FlushFlows(withRootPeer(ctx), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"), "no wildcard delete")
}

func TestSDNServiceUnit_ListPoliciesTypeFilterAcceptsEnumName(t *testing.T) {
	svc, _ := newPolicyFlowsService(t)
	id := applyACLPolicy(t, svc)
	for _, typ := range []string{"POLICY_TYPE_ACL", "acl"} {
		list, err := svc.ListPolicies(context.Background(), &platformv1.ListPoliciesRequest{Type: typ})
		require.NoError(t, err)
		require.Len(t, list.GetPolicies(), 1, typ)
		assert.Equal(t, id, list.GetPolicies()[0].GetId())
	}
	list, err := svc.ListPolicies(context.Background(), &platformv1.ListPoliciesRequest{Type: "POLICY_TYPE_QOS"})
	require.NoError(t, err)
	assert.Empty(t, list.GetPolicies())
}
