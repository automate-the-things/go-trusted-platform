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
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// listFailOVS fails every ListFlows: a switch the restarted daemon cannot read.
type listFailOVS struct {
	*ownerOVS
}

func (l *listFailOVS) ListFlows(context.Context, string) ([]*ovs.Flow, error) {
	return nil, errInjectedOVS
}

func dropAllFlows(fake *ownerOVS, bridge string) {
	fake.mu.Lock()
	fake.flows[bridge] = nil
	fake.mu.Unlock()
}

func policyStatusOf(t *testing.T, svc *SDNService, id string) platformv1.PolicyStatus {
	t.Helper()
	got, err := svc.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: id})
	require.NoError(t, err)
	return got.GetPolicy().GetStatus()
}

// A host reboot or an ovs-vswitchd restart drops the flows while the store
// keeps the records: the restarted daemon reports the policy error, not
// active, and an unchanged reapply installs the flows and makes it active.
func TestSDNService_PolicyStore_RestartAfterSwitchLostFlows(t *testing.T) {
	ctx := context.Background()
	store := filepath.Join(t.TempDir(), "sdn", "policies.json")
	svc, fake := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)
	disabled := twoRulePolicyConfig()
	disabled.Name, disabled.Enabled = "off", false
	_, err = svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p2", Config: disabled})
	require.NoError(t, err)

	// The switch kept the flows: the restored record stays active.
	svc2, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ACTIVE, policyStatusOf(t, svc2, "p1"))

	dropAllFlows(fake, "br0")
	svc3, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ERROR, policyStatusOf(t, svc3, "p1"),
		"a record whose flows the switch lost is not reported enforced")
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_INACTIVE, policyStatusOf(t, svc3, "p2"),
		"a disabled record installs nothing, so nothing is lost")

	// The error status is stored: another restart does not revive active.
	svc4, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ERROR, policyStatusOf(t, svc4, "p1"))

	_, err = svc4.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err, "an unchanged reapply puts the lost flows back")
	cookies := map[string]bool{}
	for c := range flowCookies(t, fake, "br0") {
		cookies[c] = true
	}
	assert.Equal(t, twoRuleP1Cookies(), cookies)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ACTIVE, policyStatusOf(t, svc4, "p1"))

	// One of two flows lost is a lost policy too.
	fake.mu.Lock()
	fake.flows["br0"] = fake.flows["br0"][:1]
	fake.mu.Unlock()
	svc5, err := NewSDNService("", WithOVSClient(fake), WithSDNPolicyStore(store))
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ERROR, policyStatusOf(t, svc5, "p1"))
}

// A switch the restarted daemon cannot read proves no flow: the active
// record is reported error.
func TestSDNService_PolicyStore_RestartSwitchUnreadable(t *testing.T) {
	ctx := context.Background()
	store := filepath.Join(t.TempDir(), "policies.json")
	svc, fake := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)

	svc2, err := NewSDNService("", WithOVSClient(&listFailOVS{ownerOVS: fake}), WithSDNPolicyStore(store))
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ERROR, policyStatusOf(t, svc2, "p1"))
}

func writeStore(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policies.json")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// A store whose records would make a delete remove flows the policy does
// not own, or that is inconsistent, is refused at load.
func TestSDNService_PolicyStore_RefusesTamperedRecords(t *testing.T) {
	const targets = `"targets":[{"type":"POLICY_TARGET_TYPE_BRIDGE","id":"br0"}]`
	pending := func(cookie string, table int) string {
		return fmt.Sprintf(`{"version":1,"policies":[{"id":"p1","name":"x","status":"error","config":{%s},"bridge_names":["br0"],`+
			`"pending_flows":[{"bridge":"br0","table":%d,"priority":300,"match":"ip,nw_src=192.0.2.9","actions":"drop","cookie":%q}]}]}`,
			targets, table, cookie)
	}
	own := fmt.Sprintf("0x%x", policyFlowCookie("p1", 3))

	// The well-formed record loads, so each case below fails on its one flaw.
	svc, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(writeStore(t, pending(own, 0))))
	require.NoError(t, err)
	require.Len(t, svc.policies["p1"].pendingFlows, 1)

	cases := map[string]string{
		"another policy's cookie": pending(fmt.Sprintf("0x%x", policyFlowCookie("p2", 0)), 0),
		"no policy's cookie":      pending("0x0", 0),
		"unparseable cookie":      pending("zz", 0),
		"table out of range":      pending(own, 300),
		"unknown status":          `{"version":1,"policies":[{"id":"p1","status":"enforced","config":{}}]}`,
		"bridges without targets": `{"version":1,"policies":[{"id":"p1","status":"active","config":{},"bridge_names":["br0"]}]}`,
		"pending flow without bridge": fmt.Sprintf(`{"version":1,"policies":[{"id":"p1","status":"error","config":{%s},"bridge_names":["br0"],`+
			`"pending_flows":[{"table":0,"priority":1,"match":"ip","actions":"drop","cookie":%q}]}]}`, targets, own),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(writeStore(t, body)))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrSDNPolicyStore)
		})
	}
}

// A store another local user could have written is refused: a group- or
// world-writable file or directory, or a link in place of the file.
func TestSDNService_PolicyStore_RefusesUnsafeFile(t *testing.T) {
	body := `{"version":1,"policies":[]}`
	load := func(path string) error {
		_, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(path))
		return err
	}

	t.Run("writable file", func(t *testing.T) {
		path := writeStore(t, body)
		require.NoError(t, os.Chmod(path, 0o620))
		err := load(path)
		require.ErrorIs(t, err, ErrSDNPolicyStore)
		assert.Contains(t, err.Error(), "writable by group or others")
	})
	t.Run("writable directory", func(t *testing.T) {
		path := writeStore(t, body)
		require.NoError(t, os.Chmod(filepath.Dir(path), 0o777))
		err := load(path)
		require.ErrorIs(t, err, ErrSDNPolicyStore)
		assert.Contains(t, err.Error(), "writable by group or others")
	})
	t.Run("symlink", func(t *testing.T) {
		target := writeStore(t, body)
		dir := t.TempDir()
		link := filepath.Join(dir, "policies.json")
		require.NoError(t, os.Symlink(target, link))
		err := load(link)
		require.ErrorIs(t, err, ErrSDNPolicyStore)
		assert.Contains(t, err.Error(), "not a regular file")
	})
	t.Run("corrupt is a store error", func(t *testing.T) {
		assert.ErrorIs(t, load(writeStore(t, "{")), ErrSDNPolicyStore)
	})
}

// A write tightens an existing store directory to owner-only, and the file
// it writes is owner-only too.
func TestSDNService_PolicyStore_WriteTightensDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sdn")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o777))
	store := filepath.Join(dir, "policies.json")
	svc, _ := newStoredOwnerOVSFixture(t, store)
	_, err := svc.ApplyPolicy(context.Background(), &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	info, err = os.Stat(store)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// The store is written outside the service's main lock: a policy read is
// served while a store write is held up.
func TestSDNService_PolicyStore_WriteOutsideMainLock(t *testing.T) {
	ctx := context.Background()
	svc, _ := newStoredOwnerOVSFixture(t, filepath.Join(t.TempDir(), "policies.json"))

	svc.policyStoreMu.Lock() // a slow disk: the write waits here
	done := make(chan error, 1)
	go func() {
		_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
		done <- err
	}()
	// The record is in memory once the apply reaches its store write.
	require.Eventually(t, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		return svc.policies["p1"] != nil
	}, 5*time.Second, time.Millisecond)

	read := make(chan error, 1)
	go func() {
		_, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p1"})
		read <- err
	}()
	select {
	case err := <-read:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		svc.policyStoreMu.Unlock()
		t.Fatal("GetPolicy waited for the store write")
	}
	svc.policyStoreMu.Unlock()
	require.NoError(t, <-done)
}

// A failed write is visible on the service until a later write lands.
func TestSDNService_PolicyStore_StoreErrClearsOnNextWrite(t *testing.T) {
	ctx := context.Background()
	good := filepath.Join(t.TempDir(), "policies.json")
	svc, _ := newStoredOwnerOVSFixture(t, good)
	require.NoError(t, svc.PolicyStoreErr())

	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	svc.policyStorePath = filepath.Join(blocker, "policies.json")
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.Error(t, err)
	require.Error(t, svc.PolicyStoreErr(), "the store is behind the records")

	svc.policyStorePath = good
	_, err = svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: "p1", Config: twoRulePolicyConfig()})
	require.NoError(t, err)
	assert.NoError(t, svc.PolicyStoreErr())
}

// Every field of a policy record survives the store, except the runtime
// hit and byte counters: a field added to policyResource and not to the
// store fails here.
func TestSDNService_PolicyStore_RoundTripsEveryField(t *testing.T) {
	store := filepath.Join(t.TempDir(), "policies.json")
	svc, _ := newStoredOwnerOVSFixture(t, store)
	config := twoRulePolicyConfig()
	config.Schedule = &platformv1.PolicySchedule{}
	created := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	want := policyResource{
		id: "p1", name: "web", description: "desc", policyType: "firewall", priority: 100, enabled: true,
		status: "error", rules: config.GetRules(), targets: config.GetTargets(), bridgeNames: []string{"br0"},
		schedule: config.GetSchedule(), createdAt: created, updatedAt: created.Add(time.Minute),
		flowIDs: []string{"f1", "f2"},
		pendingFlows: []policyFlow{{bridge: "br1", ruleID: "old", mod: &ovs.FlowMod{Table: 2, Priority: 9,
			Match: "ip,nw_src=192.0.2.7", Actions: "drop", Cookie: fmt.Sprintf("0x%x", policyFlowCookie("p1", 4)),
			IdleTimeout: 3, HardTimeout: 4}}},
	}
	// The guard: 17 fields, of which hitCount and byteCount are counters.
	require.Equal(t, 17, reflect.TypeOf(want).NumField(), "a new policyResource field needs a place in the store")
	rec := want
	svc.mu.Lock()
	svc.policies = map[string]*policyResource{"p1": &rec}
	svc.mu.Unlock()
	require.NoError(t, svc.savePolicies())

	svc2, err := NewSDNService("", WithOVSClient(NewMockOVSClientInterface()), WithSDNPolicyStore(store))
	require.NoError(t, err)
	got := *svc2.policies["p1"]
	require.Len(t, got.rules, len(want.rules))
	for i := range want.rules {
		assert.True(t, proto.Equal(want.rules[i], got.rules[i]), "rule %d", i)
	}
	require.Len(t, got.targets, len(want.targets))
	for i := range want.targets {
		assert.True(t, proto.Equal(want.targets[i], got.targets[i]), "target %d", i)
	}
	assert.True(t, proto.Equal(want.schedule, got.schedule))
	want.rules, want.targets, want.schedule = nil, nil, nil
	got.rules, got.targets, got.schedule = nil, nil, nil
	assert.Equal(t, want, got)
}
