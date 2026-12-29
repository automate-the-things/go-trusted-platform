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

package daemon

import (
	"flag"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

var updateRoutes = flag.Bool("update", false, "rewrite the route golden files from the code (make update-public-surface)")

// daemonRouteGoldenPath holds every "METHOD /template" a handler serves on the
// daemon's REST server with every route-mounting setter wired (switch ports
// and gateway control plane included); a route with no method matcher is
// listed as ANY (testutil.WalkServingRoutes).
const daemonRouteGoldenPath = "testdata/daemon_routes.golden"

// minimumDaemonRoutes is a vacuity floor, not the assertion: a table that
// failed to build cannot pass over an empty set.
const minimumDaemonRoutes = 100

// TestDaemonREST_EveryRouteStillExists asserts route EXISTENCE on the daemon's
// REST server, a listener of its own apart from the webservice's (whose
// tables pkg/webservice/v1 TestRegisterRoutes_EveryRouteStillExists guards).
// It compares the built table with testdata/daemon_routes.golden: a removed
// line is a route the daemon no longer serves, an added line a new route.
// make update-public-surface rewrites the golden; review the diff. After the
// freeze it is also compared with the golden of the last release.
//
// Public surface guard: rest-daemon-route-golden.
func TestDaemonREST_EveryRouteStillExists(t *testing.T) {
	built := daemonGoldenRoutes(t, func(*restCoreSources) {})

	require.GreaterOrEqualf(t, len(built), minimumDaemonRoutes,
		"the route walk enumerated only %d routes, below the %d vacuity floor: the fixture failed to build the table",
		len(built), minimumDaemonRoutes)

	if *updateRoutes {
		require.NoError(t, os.WriteFile(daemonRouteGoldenPath, testutil.RenderLines(built), 0o600))
	}
	added, removed := diffDaemonRouteGolden(t, built)
	if len(removed) > 0 {
		t.Errorf("%d route(s) the daemon used to serve are GONE from its REST table.\n"+
			"If it is intended, remove these lines from %s and say in the PR who called them and why they no longer do:\n  %s",
			len(removed), daemonRouteGoldenPath, strings.Join(removed, "\n  "))
	}
	if len(added) > 0 {
		t.Errorf("%d new route(s) are not recorded in %s.\nAdd these lines, and check each is gated:\n  %s",
			len(added), daemonRouteGoldenPath, strings.Join(added, "\n  "))
	}
	testutil.CheckReleasedGolden(t, "rest-daemon-route-golden", testutil.LineFacts, "pkg/api/daemon/"+daemonRouteGoldenPath)
}

// TestDaemonREST_GoldenCatchesDroppedGroup proves the golden sees a group
// production stops mounting: with the group's source unset, newRESTCoreRoutes
// skips it, and the comparison reports exactly its routes gone.
func TestDaemonREST_GoldenCatchesDroppedGroup(t *testing.T) {
	tests := []struct {
		group  string
		clear  func(*restCoreSources)
		prefix string
	}{
		{"NTP", func(s *restCoreSources) { s.NTP = nil }, "/api/v1/ntp/"},
		{"IAM", func(s *restCoreSources) { s.IAM = nil }, "/api/v1/iam/"},
	}
	for _, tt := range tests {
		t.Run(tt.group, func(t *testing.T) {
			built := daemonGoldenRoutes(t, tt.clear)

			added, removed := diffDaemonRouteGolden(t, built)
			assert.Empty(t, added)
			require.NotEmptyf(t, removed, "the golden did not notice the %s group was dropped", tt.group)
			for _, r := range removed {
				assert.Containsf(t, r, tt.prefix, "only the %s group was dropped", tt.group)
			}
			for _, r := range built {
				assert.NotContainsf(t, r, tt.prefix, "a nil %s source left a route mounted", tt.group)
			}
		})
	}
}

// goldenRESTCoreSources are the core sources the route golden mounts:
// daemonRESTCoreSources and the IAM fakes.
func goldenRESTCoreSources(t *testing.T) restCoreSources {
	t.Helper()
	src := daemonRESTCoreSources(t)
	iam := newMemIAM()
	src.IAM = restiam.NewQuicBaaSIAMAdapter(iam)
	src.IAMPEP = restiam.NewQuicBaaSPEPAdapter(iam.PEP())
	return src
}

// daemonGoldenRoutes mounts, through MountRESTRoutes, every group the daemon
// mounts (the constructor's groups, config delivery, BMC, the switch ports
// and the gateway control plane) and walks the routes the table serves. edit
// adjusts the core sources before newRESTCoreRoutes assembles them.
func daemonGoldenRoutes(t *testing.T, edit func(*restCoreSources)) []string {
	t.Helper()
	guard := restapi.NewScopeGuard(nil, nil, nil)
	src := goldenRESTCoreSources(t)
	edit(&src)
	routes := daemonRESTRoutes(src)
	routes.SystemTenantID = iamRESTSystemTenant
	routes.Switch = switchRESTProvider{}
	routes.GatewayControlPlane, _ = newGatewayControlPlane(t)

	s := daemonRouteServer(t)
	require.NoError(t, MountRESTRoutes(s, routes, guard))
	return testutil.WalkServingRoutes(t, s.Router())
}

// diffDaemonRouteGolden compares built with the golden: added are routes
// the golden does not record, removed are recorded routes built lacks.
func diffDaemonRouteGolden(t *testing.T, built []string) (added, removed []string) {
	t.Helper()
	data, err := os.ReadFile(daemonRouteGoldenPath)
	require.NoError(t, err, "missing %s -- it is the assertion, not a cache", daemonRouteGoldenPath)
	inGolden := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			inGolden[line] = true
		}
	}
	inBuilt := map[string]bool{}
	for _, r := range built {
		inBuilt[r] = true
		if !inGolden[r] {
			added = append(added, r)
		}
	}
	for r := range inGolden {
		if !inBuilt[r] {
			removed = append(removed, r)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}
