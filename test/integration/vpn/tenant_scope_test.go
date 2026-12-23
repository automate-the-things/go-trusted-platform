// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package vpn

import (
	"context"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// tenantScopeFixture is one peer and, where the build stores posture
// policies, one policy in each of two tenants, enrolled through the real
// platformctl binary.
type tenantScopeFixture struct {
	cli                *CLIAdapter
	tenantA, tenantB   string
	deviceA, deviceB   string
	policyA, policyB   string
	policiesConfigured bool
}

// newTenantScopeFixture enrols the two tenants' records through the CLI and
// removes them when the test ends. It skips on a node without a vpn control
// plane, and when the CLI context cannot write a second tenant (a context
// bound to the harness tenant), since the scope cannot then be seeded.
func newTenantScopeFixture(t *testing.T, ctx context.Context) *tenantScopeFixture {
	t.Helper()

	cli := NewCLIAdapter()
	if err := cli.Setup(ctx); err != nil {
		t.Skipf("CLI adapter unavailable: %v", err)
	}
	t.Cleanup(func() { _ = cli.Teardown() })

	f := &tenantScopeFixture{
		cli:     cli,
		tenantA: helpers.HarnessTenantID,
		tenantB: helpers.GenerateUniqueID("vpn-scope-b"),
		deviceA: helpers.GenerateUniqueID("vpn-scope-device-a"),
		deviceB: helpers.GenerateUniqueID("vpn-scope-device-b"),
		policyA: helpers.GenerateUniqueID("vpn-scope-policy-a"),
		policyB: helpers.GenerateUniqueID("vpn-scope-policy-b"),
	}

	cctx, cancel := ShortContext(ctx)
	defer cancel()
	if _, err := cli.ListPeers(cctx, f.tenantA); IsNotConfigured(err) {
		t.Skipf("node runs no vpn control plane: %v", err)
	}

	t.Cleanup(func() {
		cctx, cancel := ShortContext(ctx)
		defer cancel()
		_ = cli.RevokePeer(cctx, f.tenantA, f.deviceA)
		_ = cli.RevokePeer(cctx, f.tenantB, f.deviceB)
		_ = cli.DeletePosturePolicy(cctx, f.tenantA, f.policyA)
		_ = cli.DeletePosturePolicy(cctx, f.tenantB, f.policyB)
	})

	if _, err := cli.EnrolPeer(cctx, f.tenantA, f.deviceA, nil); err != nil {
		t.Fatalf("CLI EnrolPeer in %s: %v", f.tenantA, err)
	}
	if _, err := cli.EnrolPeer(cctx, f.tenantB, f.deviceB, nil); err != nil {
		t.Skipf("CLI context cannot enrol in a second tenant %s: %v", f.tenantB, err)
	}

	_, err := cli.SetPosturePolicy(cctx, f.tenantA, f.policyA, testPostureModule)
	switch {
	case err == nil:
		if _, err := cli.SetPosturePolicy(cctx, f.tenantB, f.policyB, testPostureModule); err != nil {
			t.Fatalf("CLI SetPosturePolicy in %s: %v", f.tenantB, err)
		}
		f.policiesConfigured = true
	case IsNotConfigured(err):
		t.Logf("build stores no posture policies (%v); policy scope not checked", err)
	default:
		t.Fatalf("CLI SetPosturePolicy in %s: %v", f.tenantA, err)
	}
	return f
}

// listsPolicy reports whether policies holds the named policy.
func listsPolicy(policies []*platformv1.VPNPosturePolicy, name string) bool {
	for _, p := range policies {
		if p.GetName() == name {
			return true
		}
	}
	return false
}

// TestVPNCLI_ListIsTenantScoped: `platformctl vpn peer list --tenant <a>` and
// `vpn posture-policy list --tenant <a>` print tenant a's records and never
// tenant b's (row #2421: every tenant-scoped list reads one tenant).
func TestVPNCLI_ListIsTenantScoped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f := newTenantScopeFixture(t, ctx)

	cctx, cancel := ShortContext(ctx)
	defer cancel()

	peers, err := f.cli.ListPeers(cctx, f.tenantA)
	if err != nil {
		t.Fatalf("CLI peer list --tenant %s: %v", f.tenantA, err)
	}
	if !listsPeer(peers, f.deviceA) {
		t.Fatalf("peer list --tenant %s lists %v, want %s among them", f.tenantA, peers, f.deviceA)
	}
	if listsPeer(peers, f.deviceB) {
		t.Fatalf("peer list --tenant %s lists tenant %s's peer %s", f.tenantA, f.tenantB, f.deviceB)
	}
	for _, p := range peers {
		if p.GetTenantId() != f.tenantA {
			t.Fatalf("peer list --tenant %s lists %s of tenant %s", f.tenantA, p.GetDeviceId(), p.GetTenantId())
		}
	}

	if !f.policiesConfigured {
		return
	}
	policies, err := f.cli.ListPosturePolicies(cctx, f.tenantA)
	if err != nil {
		t.Fatalf("CLI posture-policy list --tenant %s: %v", f.tenantA, err)
	}
	if !listsPolicy(policies, f.policyA) {
		t.Fatalf("posture-policy list --tenant %s lists %v, want %s among them", f.tenantA, policies, f.policyA)
	}
	if listsPolicy(policies, f.policyB) {
		t.Fatalf("posture-policy list --tenant %s lists tenant %s's policy %s", f.tenantA, f.tenantB, f.policyB)
	}
	for _, p := range policies {
		if p.GetTenantId() != f.tenantA {
			t.Fatalf("posture-policy list --tenant %s lists %s of tenant %s", f.tenantA, p.GetName(), p.GetTenantId())
		}
	}
}

// requireOneTenantOrInvalid checks the answer to a list with no --tenant. A
// transport that passes the omitted tenant on is refused as an invalid
// argument; REST fills in the caller's own tenant and answers that tenant's
// records. Records of two tenants are wrong on every transport.
func requireOneTenantOrInvalid[R interface{ GetTenantId() string }](t *testing.T, list string, records []R, err error) {
	t.Helper()
	if err != nil {
		if !IsInvalid(err) {
			t.Fatalf("%s with no --tenant returned %v, want invalid argument", list, err)
		}
		return
	}
	for _, r := range records {
		if r.GetTenantId() == "" || r.GetTenantId() != records[0].GetTenantId() {
			t.Fatalf("%s with no --tenant lists records of tenants %q and %q, want one tenant's", list, records[0].GetTenantId(), r.GetTenantId())
		}
	}
}

// TestVPNCLI_EmptyTenantDoesNotListEveryTenant: `platformctl vpn peer list`
// and `vpn posture-policy list` with no --tenant, after records exist in two
// tenants, are refused as an invalid argument or answer one tenant's records,
// and never print both tenants' records (row #2421).
func TestVPNCLI_EmptyTenantDoesNotListEveryTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f := newTenantScopeFixture(t, ctx)

	cctx, cancel := ShortContext(ctx)
	defer cancel()

	peers, err := f.cli.ListPeers(cctx, "")
	requireOneTenantOrInvalid(t, "peer list", peers, err)

	if !f.policiesConfigured {
		return
	}
	policies, err := f.cli.ListPosturePolicies(cctx, "")
	requireOneTenantOrInvalid(t, "posture-policy list", policies, err)
}
