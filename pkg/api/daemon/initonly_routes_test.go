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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// initOnlyRouteGoldenPath records every route the platform serves before it
// is unsealed, one "METHOD /path" line each, sorted.
const initOnlyRouteGoldenPath = "testdata/initonly_routes.golden"

// initOnlyProbeMethods are the methods tried on every path: each one the
// golden does not list for the path must answer 405. They are every standard
// method and one extension method, which no route can name by accident.
var initOnlyProbeMethods = []string{
	http.MethodPost, http.MethodGet, http.MethodHead, http.MethodPut,
	http.MethodDelete, http.MethodPatch, http.MethodOptions,
	http.MethodConnect, http.MethodTrace, "PROPFIND",
}

// initOnlyProbe says how a listed route is recognised on a live listener: the
// platform state it answers 200 in, and the service calls one request makes.
// Every listed route also reads the platform state to answer, which is all
// that tells the health handler from one that only writes 200.
type initOnlyProbe struct {
	state       rest.PlatformState
	initCalls   int32
	unsealCalls int32
}

// initOnlyProbes has one probe for each line of the golden. A route wired to
// another route's handler answers another status or calls another service.
var initOnlyProbes = map[string]initOnlyProbe{
	"GET /healthz":  {state: rest.PlatformStateUninitialized},
	"HEAD /healthz": {state: rest.PlatformStateUninitialized},
	"POST /init":    {state: rest.PlatformStateUninitialized, initCalls: 1},
	"POST /unseal":  {state: rest.PlatformStateSealed, unsealCalls: 1},
}

// TestInitOnlyServer_EveryRouteStillExists guards the pre-unseal REST
// surface: the routes InitHandlers binds before the barrier is unsealed.
// The route table must match testdata/initonly_routes.golden line for line,
// and a running InitOnlyServer must, on its loopback HTTP listener and on
// its Unix socket, answer 200 to every listed method and path from the right
// handler (seen by the service it calls and its read of the platform state), answer 405 to a method a path does
// not list, and answer 404 to an unlisted path.
// make update-public-surface rewrites the golden; review the diff. After the
// freeze it is also compared with the golden of the last release.
//
// Public surface guard: rest-init-route-golden.
func TestInitOnlyServer_EveryRouteStillExists(t *testing.T) {
	built := rest.InitRouteLines()
	if publicnames.Updating() {
		require.NoError(t, os.WriteFile(initOnlyRouteGoldenPath, testutil.RenderLines(built), 0o600))
	}
	added, removed := diffInitOnlyRouteGolden(t, built)
	if len(removed) > 0 {
		t.Errorf("%d pre-unseal route(s) are GONE from the init route table.\n"+
			"If it is intended, remove these lines from %s and say in the PR who called them and why they no longer do:\n  %s",
			len(removed), initOnlyRouteGoldenPath, strings.Join(removed, "\n  "))
	}
	if len(added) > 0 {
		t.Errorf("%d new pre-unseal route(s) are not recorded in %s.\n"+
			"Add these lines, and check each is safe to serve while sealed:\n  %s",
			len(added), initOnlyRouteGoldenPath, strings.Join(added, "\n  "))
	}
	testutil.CheckReleasedGolden(t, "rest-init-route-golden", testutil.LineFacts, "pkg/api/daemon/"+initOnlyRouteGoldenPath)

	dir, err := os.MkdirTemp("", "iors")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "p.sock")
	state := newFakeStateProvider(rest.PlatformStateUninitialized)
	initSvc := &fakeInit{resp: &rest.BarrierInitResponse{}}
	unsealSvc := &fakeUnseal{resp: &rest.BarrierUnsealResponse{}}
	srv := startInitOnly(t, InitOnlyConfig{
		SocketPath:       socket,
		State:            state,
		Init:             initSvc,
		Unseal:           unsealSvc,
		InitAttemptBurst: 1000,
	})

	httpClient := newInitOnlyProbeClient(t, nil)
	unixClient := newInitOnlyProbeClient(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	})
	listeners := []struct {
		name   string
		client *http.Client
		base   string
	}{
		{name: "http", client: httpClient, base: "http://" + srv.HTTPListenAddr()},
		{name: "unix", client: unixClient, base: "http://platformd"},
	}

	listed := initOnlyGoldenMethods(t)
	for _, l := range listeners {
		// probe sends one request in the given state and checks its status,
		// how often it called each service, and that it read the platform
		// state if, and only if, it was accepted.
		probe := func(method, path string, want int, p initOnlyProbe) {
			t.Helper()
			state.state.Store(p.state)
			state.reads.Store(0)
			initSvc.called.Store(0)
			unsealSvc.called.Store(0)
			if code := initOnlyStatus(t, l.client, method, l.base+path); code != want {
				t.Errorf("%s: %s %s while %s answered %d, want %d", l.name, method, path, p.state, code, want)
			}
			if reads, accepted := state.reads.Load(), want == http.StatusOK; (reads > 0) != accepted {
				t.Errorf("%s: %s %s read the platform state %d time(s), want a read: %t", l.name, method, path, reads, accepted)
			}
			if got := initSvc.called.Load(); got != p.initCalls {
				t.Errorf("%s: %s %s called the init service %d time(s), want %d", l.name, method, path, got, p.initCalls)
			}
			if got := unsealSvc.called.Load(); got != p.unsealCalls {
				t.Errorf("%s: %s %s called the unseal service %d time(s), want %d", l.name, method, path, got, p.unsealCalls)
			}
		}
		for path, methods := range listed {
			for method := range methods {
				want, ok := initOnlyProbes[method+" "+path]
				require.Truef(t, ok, "%s %s has no probe: add one to initOnlyProbes", method, path)
				probe(method, path, http.StatusOK, want)
				// The state that accepts a listed method must still refuse
				// every unlisted one, without calling a service.
				for _, m := range initOnlyProbeMethods {
					if !methods[m] {
						probe(m, path, http.StatusMethodNotAllowed, initOnlyProbe{state: want.state})
					}
				}
			}
		}
		if code := initOnlyStatus(t, l.client, http.MethodGet, l.base+"/api/v1/status"); code != http.StatusNotFound {
			t.Errorf("%s: GET /api/v1/status answered %d, want 404", l.name, code)
		}
	}
}

// newInitOnlyProbeClient returns a client that dials with dial (nil for the
// default TCP dialer) and reports a redirect instead of following it, so a
// probe sees the first answer of the route it asked for.
func newInitOnlyProbeClient(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	t.Helper()
	transport := &http.Transport{DialContext: dial}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// A listed route that starts redirecting to another path must fail its probe,
// even when the other path answers 200.
func TestInitOnlyProbeClient_ReportsRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/init", http.RedirectHandler("/moved", http.StatusTemporaryRedirect))
	mux.HandleFunc("/moved", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()

	dialServer := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	require.Equal(t, http.StatusTemporaryRedirect,
		initOnlyStatus(t, newInitOnlyProbeClient(t, nil), http.MethodPost, srv.URL+"/init"))
	require.Equal(t, http.StatusTemporaryRedirect,
		initOnlyStatus(t, newInitOnlyProbeClient(t, dialServer), http.MethodPost, "http://platformd/init"))
}

// initOnlyStatus sends method to url with an empty JSON body and returns the
// status code.
func initOnlyStatus(t *testing.T, client *http.Client, method, url string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	require.NoErrorf(t, err, "%s %s", method, url)
	defer resp.Body.Close()
	return resp.StatusCode
}

// readInitOnlyRouteGolden returns the non-empty lines of the golden.
func readInitOnlyRouteGolden(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(initOnlyRouteGoldenPath)
	require.NoError(t, err, "missing %s -- it is the assertion, not a cache", initOnlyRouteGoldenPath)
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// initOnlyGoldenMethods maps each path of the golden to its listed methods.
func initOnlyGoldenMethods(t *testing.T) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	for _, line := range readInitOnlyRouteGolden(t) {
		method, path, ok := strings.Cut(line, " ")
		require.Truef(t, ok, "golden line %q is not \"METHOD /path\"", line)
		if out[path] == nil {
			out[path] = map[string]bool{}
		}
		out[path][method] = true
	}
	require.NotEmpty(t, out, "%s lists no routes", initOnlyRouteGoldenPath)
	return out
}

// diffInitOnlyRouteGolden returns the built lines missing from the golden
// (added) and the golden lines missing from the built table (removed).
func diffInitOnlyRouteGolden(t *testing.T, built []string) (added, removed []string) {
	t.Helper()
	inGolden := map[string]bool{}
	for _, line := range readInitOnlyRouteGolden(t) {
		inGolden[line] = true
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
