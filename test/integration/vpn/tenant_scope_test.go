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

// tenantScopeFixture is one peer and one posture policy in each of two
// tenants, enrolled through the real platformctl binary.
type tenantScopeFixture struct {
	cli              *CLIAdapter
	tenantA, tenantB string
	deviceA, deviceB string
	policyA, policyB string
}

// newTenantScopeFixture enrols the two tenants' records through the CLI and
// removes them when the test ends. The CLI runs in the local Unix context,
// whose operator is bound to no tenant and is authorized to write in any, so
// both tenants must seed: an error there fails the test. The one skip is a node
// that runs no vpn control plane.
func newTenantScopeFixture(t *testing.T, ctx context.Context) *tenantScopeFixture {
	t.Helper()

	cli := NewCLIAdapter()
	helpers.RequireAdapterSetup(t, "vpn", cli.Name(), cli.Setup(ctx))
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
	if _, err := cli.ListPeers(cctx, f.tenantA); IsNoControlPlane(err) {
		t.Skipf("node runs no vpn control plane: %v", err)
	} else if err != nil {
		t.Fatalf("CLI peer list --tenant %s: %v", f.tenantA, err)
	}

	t.Cleanup(func() {
		cctx, cancel := ShortContext(ctx)
		defer cancel()
		_ = cli.RevokePeer(cctx, f.tenantA, f.deviceA)
		_ = cli.RevokePeer(cctx, f.tenantB, f.deviceB)
		_ = cli.DeletePosturePolicy(cctx, f.tenantA, f.policyA)
		_ = cli.DeletePosturePolicy(cctx, f.tenantB, f.policyB)
	})

	for _, seed := range []struct{ tenant, device, policy string }{
		{f.tenantA, f.deviceA, f.policyA},
		{f.tenantB, f.deviceB, f.policyB},
	} {
		if _, err := cli.EnrolPeer(cctx, seed.tenant, seed.device, nil); err != nil {
			t.Fatalf("CLI EnrolPeer in %s: %v", seed.tenant, err)
		}
		if _, err := cli.SetPosturePolicy(cctx, seed.tenant, seed.policy, testPostureModule); err != nil {
			t.Fatalf("CLI SetPosturePolicy in %s: %v", seed.tenant, err)
		}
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

// TestVPNCLI_EmptyTenantDoesNotListEveryTenant: `platformctl vpn peer list`
// and `vpn posture-policy list` with no --tenant, after records exist in two
// tenants, are refused as an invalid argument (row #2421). The CLI adapter
// runs in the local Unix context, whose operator is bound to no tenant, so no
// transport fills one in and any answer but the refusal is wrong.
func TestVPNCLI_EmptyTenantDoesNotListEveryTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f := newTenantScopeFixture(t, ctx)

	cctx, cancel := ShortContext(ctx)
	defer cancel()

	if peers, err := f.cli.ListPeers(cctx, ""); !IsInvalid(err) {
		t.Fatalf("peer list with no --tenant returned %v, %v; want invalid argument", peers, err)
	}

	if policies, err := f.cli.ListPosturePolicies(cctx, ""); !IsInvalid(err) {
		t.Fatalf("posture-policy list with no --tenant returned %v, %v; want invalid argument", policies, err)
	}
}

// TestVPNREST_OmittedTenantIsTheCallersOwn: a REST list that omits tenant_id
// answers the tenant the caller's credential is bound to, the harness tenant:
// its seeded records are there and every record listed is that tenant's
// (row #2421).
func TestVPNREST_OmittedTenantIsTheCallersOwn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	// The gate comes before the fixture, so no fixture outcome can hide a REST
	// transport that is down.
	rest := NewRESTAdapter()
	gate := helpers.NewAdapterGate(t, "vpn", rest.Name())
	gate.RequireSetup(t, rest.Name(), rest.Setup(ctx))
	t.Cleanup(func() { _ = rest.Teardown() })

	f := newTenantScopeFixture(t, ctx)

	cctx, cancel := ShortContext(ctx)
	defer cancel()

	peers, err := rest.ListPeers(cctx, "")
	if err != nil {
		t.Fatalf("REST peer list with no tenant_id: %v", err)
	}
	if !listsPeer(peers, f.deviceA) {
		t.Fatalf("REST peer list with no tenant_id lists %v, want the caller's peer %s among them", peers, f.deviceA)
	}
	for _, p := range peers {
		if p.GetTenantId() != f.tenantA {
			t.Fatalf("REST peer list with no tenant_id lists %s of tenant %q, want tenant %q only", p.GetDeviceId(), p.GetTenantId(), f.tenantA)
		}
	}

	policies, err := rest.ListPosturePolicies(cctx, "")
	if err != nil {
		t.Fatalf("REST posture-policy list with no tenant_id: %v", err)
	}
	if !listsPolicy(policies, f.policyA) {
		t.Fatalf("REST posture-policy list with no tenant_id lists %v, want the caller's policy %s among them", policies, f.policyA)
	}
	for _, p := range policies {
		if p.GetTenantId() != f.tenantA {
			t.Fatalf("REST posture-policy list with no tenant_id lists %s of tenant %q, want tenant %q only", p.GetName(), p.GetTenantId(), f.tenantA)
		}
	}
}
