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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newStoredOwnerOVSFixture(t *testing.T, store string) (*SDNService, *ownerOVS) {
	t.Helper()
	inner := &replacingOVS{MockOVSClientInterface: NewMockOVSClientInterface()}
	inner.AddBridgeToMock("br0", &ovs.Bridge{UUID: "uuid-br0", Name: "br0"})
	fake := &ownerOVS{replacingOVS: inner}
	svc, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	return svc, fake
}

func flowCookies(t *testing.T, fake *ownerOVS, bridge string) map[string]string {
	t.Helper()
	flows, err := fake.ListFlows(context.Background(), bridge)
	require.NoError(t, err)
	out := make(map[string]string, len(flows))
	for _, fl := range flows {
		out[fl.Cookie] = fl.Match
	}
	return out
}

// A daemon restarted while OVS keeps the policy's flows restores the record
// from the store, so an unchanged reapply, an update and a delete all
// succeed as the policy's own, and the store follows each of them (#2461).
func TestSDNService_PolicyStore_RestartReapplyUpdateDelete(t *testing.T) {
	ctx := context.Background()
	store := filepath.Join(t.TempDir(), "sdn", "policies.json")
	svc, fake := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)

	// Restart: same switch, same store.
	svc2, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	got, err := svc2.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p1"})
	require.NoError(t, err)
	assert.Equal(t, "web", got.GetPolicy().GetConfig().GetName())

	_, err = svc2.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err, "an unchanged reapply after a restart is the policy's own")
	cookies := map[string]bool{}
	for c := range flowCookies(t, fake, "br0") {
		cookies[c] = true
	}
	assert.Equal(t, twoRuleP1Cookies(), cookies)

	// Update after another restart: deny-b moves to another source.
	svc3, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	updated := twoRulePolicyConfig()
	updated.Rules[1].Match = &platformv1.PolicyRuleMatch{SourceIp: "192.0.2.30"}
	_, err = svc3.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: updated})
	require.NoError(t, err)
	flows := flowCookies(t, fake, "br0")
	require.Len(t, flows, 2, "the replaced rule's flow is withdrawn")
	assert.Contains(t, flows[fmt.Sprintf("0x%x", policyFlowCookie("p1", 1))], "192.0.2.30")

	// Delete after another restart removes every flow and the record.
	svc4, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	_, err = svc4.DeletePolicy(ctx, &platformv1.DeletePolicyRequest{PolicyId: "p1"})
	require.NoError(t, err)
	assert.Empty(t, flowCookies(t, fake, "br0"))

	svc5, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	_, err = svc5.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p1"})
	assert.Equal(t, codes.NotFound, status.Code(err), "the deleted record does not come back")
}

// The restored records keep collision protection: after a restart another
// ID with the same cookie hash is refused by the record, and a flow at an
// entry no record holds still refuses a reapply.
func TestSDNService_PolicyStore_RestartKeepsCollisionProtection(t *testing.T) {
	const first, second = "0518cd1c11c51ee791e80b24", "60a173ed4966add101d89b26"
	require.Equal(t, policyFlowCookie(first, 0), policyFlowCookie(second, 0), "the two IDs collide")
	ctx := context.Background()
	store := filepath.Join(t.TempDir(), "policies.json")
	svc, fake := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: first, Config: &platformv1.PolicyConfig{
		Name: "first", Priority: 100, Enabled: true,
		Rules: []*platformv1.PolicyRule{{RuleId: "deny-a", Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY,
			Match: &platformv1.PolicyRuleMatch{SourceIp: "192.0.2.10"}}},
		Targets: []*platformv1.PolicyTarget{bridgeTarget("br0")},
	}})
	require.NoError(t, err)

	svc2, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	_, err = svc2.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: second, Config: &platformv1.PolicyConfig{
		Name: "second", Priority: 100, Enabled: true,
		Rules: []*platformv1.PolicyRule{{RuleId: "deny-b", Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY,
			Match: &platformv1.PolicyRuleMatch{SourceIp: "192.0.2.20"}}},
		Targets: []*platformv1.PolicyTarget{bridgeTarget("br0")},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), first, "the restored record names the colliding policy")
}

// Pending flows (an uncertain removal) survive the restart, so a delete in
// the restarted daemon still withdraws them.
func TestSDNService_PolicyStore_PendingFlowsRoundTrip(t *testing.T) {
	ctx := context.Background()
	store := filepath.Join(t.TempDir(), "policies.json")
	svc, fake := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)

	// A stray flow of the policy the switch still holds, recorded pending.
	stray := &ovs.FlowMod{Table: 0, Priority: 300, Match: "ip,nw_src=192.0.2.99", Actions: "drop",
		Cookie: fmt.Sprintf("0x%x", policyFlowCookie("p1", 5)), IdleTimeout: 7, HardTimeout: 9}
	require.NoError(t, fake.replacingOVS.AddFlow(ctx, "br0", stray))
	require.NoError(t, svc.markPolicyError("p1", []policyFlow{{bridge: "br0", ruleID: "old", mod: stray}}))

	svc2, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	svc2.mu.RLock()
	restored := *svc2.policies["p1"]
	svc2.mu.RUnlock()
	assert.Equal(t, "error", restored.status)
	require.Len(t, restored.pendingFlows, 1)
	assert.Equal(t, policyFlow{bridge: "br0", ruleID: "old", mod: stray}, restored.pendingFlows[0])
	assert.Equal(t, []string{"br0"}, restored.bridgeNames)
	require.Len(t, restored.rules, 2)
	assert.Equal(t, "192.0.2.20", restored.rules[1].GetMatch().GetSourceIp())

	_, err = svc2.DeletePolicy(ctx, &platformv1.DeletePolicyRequest{PolicyId: "p1"})
	require.NoError(t, err)
	assert.Empty(t, flowCookies(t, fake, "br0"), "the pending flow is withdrawn too")
}

// A store that cannot be read or decoded fails the service closed; a
// missing one is a first start with no records.
func TestSDNService_PolicyStore_LoadRefusals(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent", "policies.json")
	svc, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(missing))
	require.NoError(t, err)
	assert.Empty(t, svc.policies)

	cases := map[string]string{
		"corrupt":      "{not json",
		"version":      `{"version":99,"policies":[]}`,
		"no id":        `{"version":1,"policies":[{"name":"x","config":{}}]}`,
		"duplicate id": `{"version":1,"policies":[{"id":"p1","config":{}},{"id":"p1","config":{}}]}`,
		"bad config":   `{"version":1,"policies":[{"id":"p1","config":{"rules":"nope"}}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policies.json")
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			_, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(path))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "restore SDN policy records")
		})
	}

	t.Run("unreadable", func(t *testing.T) {
		// A directory at the store path cannot be read as a file.
		path := filepath.Join(t.TempDir(), "policies.json")
		require.NoError(t, os.Mkdir(path, 0o700))
		_, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(path))
		require.Error(t, err)
	})
}

// A record that cannot be persisted is reported: the apply answers
// Internal, since a restart would lose the ownership of its flows.
func TestSDNService_PolicyStore_SaveFailureIsReported(t *testing.T) {
	ctx := context.Background()
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	svc, _ := newStoredOwnerOVSFixture(t, filepath.Join(t.TempDir(), "policies.json"))
	// The store's directory is now a file: every write fails.
	svc.policyStorePath = filepath.Join(blocker, "policies.json")

	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "persist policy")

	_, err = svc.DeletePolicy(ctx, &platformv1.DeletePolicyRequest{PolicyId: "p1"})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "persist removal")
}
