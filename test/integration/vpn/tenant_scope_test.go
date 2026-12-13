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
// removes them when the test ends. The CLI runs as the unbound local operator
// over the daemon's Unix socket, so it can seed both tenants. The tests need a
// configured vpn control plane: a node without one, or a store that fails,
// fails the test, so the isolation assertions always run. Only a build
// without the policy engine (no opa tag) leaves the posture-policy half out.
func newTenantScopeFixture(t *testing.T, ctx context.Context) *tenantScopeFixture {
	t.Helper()

	cli := NewCLIAdapter()
	if err := cli.Setup(ctx); err != nil {
		t.Fatalf("CLI adapter unavailable: %v", err)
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
	if _, err := cli.ListPeers(cctx, f.tenantA); err != nil {
		t.Fatalf("CLI peer list --tenant %s: %v (the tenant-scope checks need a configured vpn control plane)", f.tenantA, err)
	}

	t.Cleanup(func() {
		cctx, cancel := ShortContext(ctx)
		defer cancel()
		_ = cli.RevokePeer(cctx, f.tenantA, f.deviceA)
		_ = cli.RevokePeer(cctx, f.tenantB, f.deviceB)
		_ = cli.DeletePosturePolicy(cctx, f.tenantA, f.policyA)
		_ = cli.DeletePosturePolicy(cctx, f.tenantB, f.policyB)
	})

	for _, seed := range []struct{ tenant, device string }{{f.tenantA, f.deviceA}, {f.tenantB, f.deviceB}} {
		if _, err := cli.EnrolPeer(cctx, seed.tenant, seed.device, nil); err != nil {
			t.Fatalf("CLI EnrolPeer in %s: %v", seed.tenant, err)
		}
	}

	_, err := cli.SetPosturePolicy(cctx, f.tenantA, f.policyA, testPostureModule)
	switch {
	case err == nil:
		if _, err := cli.SetPosturePolicy(cctx, f.tenantB, f.policyB, testPostureModule); err != nil {
			t.Fatalf("CLI SetPosturePolicy in %s: %v", f.tenantB, err)
		}
		f.policiesConfigured = true
	case isPolicyEngineUnavailable(err):
		t.Logf("build has no policy engine (%v); policy scope not checked", err)
	default:
		t.Fatalf("CLI SetPosturePolicy in %s: %v", f.tenantA, err)
	}
	return f
}

// isPolicyEngineUnavailable reports whether err is the refusal of a build
// without the policy engine (vpn.ErrPolicyEngineUnavailable), and not some
// other unavailable store.
func isPolicyEngineUnavailable(err error) bool {
	return matches(err, []string{"the policy engine is unavailable"})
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

// TestVPNCLI_EmptyTenantDoesNotListEveryTenant: `platformctl vpn peer list`
// and `vpn posture-policy list` with no --tenant, after records exist in two
// tenants, are refused as an invalid argument (the tenant is required) and
// never print both tenants' records (row #2421).
func TestVPNCLI_EmptyTenantDoesNotListEveryTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f := newTenantScopeFixture(t, ctx)

	cctx, cancel := ShortContext(ctx)
	defer cancel()

	peers, err := f.cli.ListPeers(cctx, "")
	switch {
	case err == nil:
		if listsPeer(peers, f.deviceA) && listsPeer(peers, f.deviceB) {
			t.Fatalf("peer list with no --tenant lists both %s and %s", f.tenantA, f.tenantB)
		}
		t.Fatalf("peer list with no --tenant answered %v, want the tenant-required refusal", peers)
	case !IsInvalid(err):
		t.Fatalf("peer list with no --tenant returned %v, want invalid argument", err)
	}

	if !f.policiesConfigured {
		return
	}
	policies, err := f.cli.ListPosturePolicies(cctx, "")
	switch {
	case err == nil:
		if listsPolicy(policies, f.policyA) && listsPolicy(policies, f.policyB) {
			t.Fatalf("posture-policy list with no --tenant lists both %s and %s", f.tenantA, f.tenantB)
		}
		t.Fatalf("posture-policy list with no --tenant answered %v, want the tenant-required refusal", policies)
	case !IsInvalid(err):
		t.Fatalf("posture-policy list with no --tenant returned %v, want invalid argument", err)
	}
}
