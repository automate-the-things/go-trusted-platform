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

package v1

import (
	"flag"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

var updateRoutes = flag.Bool("update", false, "rewrite the route golden files from the code (make update-public-surface)")

// routeGoldenPath holds every "METHOD /template" a handler serves on the
// general listener (SurfaceFull): the root routes, the canonical
// trust-bootstrap route, /v2 and the API. A served route with no method
// matcher is listed as ANY (testutil.WalkServingRoutes).
const routeGoldenPath = "testdata/routes.golden"

// edgeRouteGoldenPath holds every "METHOD /template" the edge listener's
// table (SurfaceEdge: the ACME group) serves.
const edgeRouteGoldenPath = "testdata/edge_routes.golden"

// provisioningRouteGoldenPath holds every "METHOD /template" the provisioning
// listener's table (SurfaceProvisioning) serves.
const provisioningRouteGoldenPath = "testdata/provisioning_routes.golden"

// minimumEdgeRoutes is the edge table's vacuity floor: the ACME directory.
const minimumEdgeRoutes = 1

// minimumProvisioningRoutes is the provisioning table's vacuity floor: the
// config fetch.
const minimumProvisioningRoutes = 1

// minimumRoutes is a vacuity floor, not the assertion.
//
// The assertion is the golden comparison below. This exists so that a renamed
// fixture, a moved package or a router that fails to build cannot turn this
// test into a pass over an empty set -- the failure mode that made every
// OTHER route-table test in this package unable to notice a deleted router
// (#348). A guard that cannot fail is worse than no guard, because it reads
// as coverage.
const minimumRoutes = 300

// TestRegisterRoutes_EveryRouteStillExists asserts route EXISTENCE, for each
// route table the webservice mounts on a listener of its own, each built
// through MountSurface as buildRoutes builds it: the general listener
// (testdata/routes.golden), the edge listener (testdata/edge_routes.golden)
// and the provisioning listener (testdata/provisioning_routes.golden). The
// daemon's REST server is a separate listener with its own guard
// (pkg/api/daemon TestDaemonREST_EveryRouteStillExists).
//
// Every other route-table test in this package asserts a property OF EACH
// ROUTE THAT HAPPENS TO BE THERE -- that it denies without a credential, that
// it carries an exemption justification, that a client claim resolves. All of
// them iterate the built table, so deleting a live router makes every one of
// them iterate a smaller set and pass. This is the test that notices.
//
// It compares the built table against a checked-in list rather than counting,
// because a count hides a swap: twelve routes added under one prefix and
// twelve removed under another nets to zero.
//
// WHEN THIS FAILS the diff on the golden file is the review artifact,
// and it is designed to be read rather than approved:
//
//   - every line is one "METHOD /template" -- semantic, not serialized state;
//   - the list is sorted, so a change is a minimal +/- rather than a reflow;
//   - an ADDED line is a new route, and the reviewer's question is whether it
//     is authorized (TestRegisterRoutes_EveryRouteDeniesWithoutCredential
//     answers that independently);
//   - a REMOVED line is a route the platform no longer serves, and that is a
//     claim about the product, not about the test. It needs a sentence in the
//     PR saying who called it and why they no longer do.
//
// Rewrite the files with make update-public-surface and review the diff line by
// line. After the freeze a rewritten file does not accept a removal: the test
// also compares each file with the one of the last release.
//
// Public surface guard: rest-route-golden.
func TestRegisterRoutes_EveryRouteStillExists(t *testing.T) {
	for _, listener := range []struct {
		name, surface, golden string
		floor                 int
	}{
		{"general listener", SurfaceFull, routeGoldenPath, minimumRoutes},
		{"edge listener", SurfaceEdge, edgeRouteGoldenPath, minimumEdgeRoutes},
		{"provisioning listener", SurfaceProvisioning, provisioningRouteGoldenPath, minimumProvisioningRoutes},
	} {
		t.Run(listener.name, func(t *testing.T) {
			requireRouteGolden(t, listener.golden, mountSurfaceRoutes(t, listener.surface), listener.floor)
		})
	}
	testutil.CheckReleasedGolden(t, "rest-route-golden", testutil.LineFacts,
		"pkg/webservice/v1/"+routeGoldenPath,
		"pkg/webservice/v1/"+edgeRouteGoldenPath,
		"pkg/webservice/v1/"+provisioningRouteGoldenPath)
}

// mountSurfaceRoutes builds the route table a listener of surface carries
// through MountSurface, the assembly webserver_v1.go buildRoutes uses, with
// every route-producing service enabled (the /v2 distribution backend
// included), and returns what its handlers serve.
func mountSurfaceRoutes(t *testing.T, surface string) []string {
	t.Helper()
	v1Router := newGatedTestV1Router(t, &testHandlerRegistry{
		tokenHandler:   &anonymousAuth{},
		ociDistBackend: &stubOCIDistBackend{},
	})
	root := mux.NewRouter()
	mounted, err := v1Router.MountSurface(root, surface, "/api/v1")
	require.NoError(t, err)
	require.True(t, mounted, "the %s listener mounted no route", surface)
	return testutil.WalkServingRoutes(t, root)
}

// TestMountSurface_UnknownSurfaceMountsNothing: a surface name MountSurface
// does not know (the empty name included) is refused with
// *ErrUnknownSurface and mounts no route, so an unchecked name never falls
// through to the full administrative table.
func TestMountSurface_UnknownSurfaceMountsNothing(t *testing.T) {
	for _, surface := range []string{"", "public", "FULL"} {
		v1Router := newGatedTestV1Router(t, &testHandlerRegistry{
			tokenHandler:   &anonymousAuth{},
			ociDistBackend: &stubOCIDistBackend{},
		})
		root := mux.NewRouter()
		mounted, err := v1Router.MountSurface(root, surface, "/api/v1")
		var unknown *ErrUnknownSurface
		require.ErrorAs(t, err, &unknown, "surface %q", surface)
		require.Equal(t, surface, unknown.Surface)
		require.False(t, mounted, "surface %q", surface)
		require.Empty(t, testutil.WalkServingRoutes(t, root), "surface %q mounted routes", surface)
	}
}

// requireRouteGolden compares one built route table with its golden file and
// fails on every route added or removed, and when the walk found fewer than
// floor routes.
func requireRouteGolden(t *testing.T, goldenPath string, built []string, floor int) {
	t.Helper()
	require.GreaterOrEqualf(t, len(built), floor,
		"the route walk enumerated only %d routes, below the %d vacuity floor. "+
			"The fixture almost certainly failed to build the table -- fix that rather "+
			"than lowering the floor, or this test passes over an empty set",
		len(built), floor)

	if *updateRoutes {
		require.NoError(t, os.WriteFile(goldenPath, testutil.RenderLines(built), 0o600))
	}
	data, err := os.ReadFile(goldenPath)
	require.NoError(t, err, "missing %s -- it is the assertion, not a cache", goldenPath)

	golden := make([]string, 0, len(built))
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			golden = append(golden, line)
		}
	}
	sort.Strings(golden)

	added, removed := diffRouteSets(golden, built)

	if len(removed) > 0 {
		t.Errorf("%d route(s) the platform used to serve are GONE from the built table.\n"+
			"This is the deletion every other route test in this package cannot see.\n"+
			"If it is intended, remove these lines from %s and say in the PR who called "+
			"them and why they no longer do:\n  %s",
			len(removed), goldenPath, strings.Join(removed, "\n  "))
	}
	if len(added) > 0 {
		t.Errorf("%d new route(s) are not recorded in %s.\n"+
			"Add these lines, and check each is gated -- a new route is unauthenticated "+
			"until something says otherwise:\n  %s",
			len(added), goldenPath, strings.Join(added, "\n  "))
	}
}

// diffRouteSets returns the routes present only in built (added) and only in
// golden (removed).
func diffRouteSets(golden, built []string) (added, removed []string) {
	inGolden := make(map[string]bool, len(golden))
	for _, r := range golden {
		inGolden[r] = true
	}
	inBuilt := make(map[string]bool, len(built))
	for _, r := range built {
		inBuilt[r] = true
	}

	for _, r := range built {
		if !inGolden[r] {
			added = append(added, r)
		}
	}
	for _, r := range golden {
		if !inBuilt[r] {
			removed = append(removed, r)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}
