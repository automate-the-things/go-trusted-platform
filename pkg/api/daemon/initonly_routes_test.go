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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

// initOnlyRouteGoldenPath records every route the platform serves before it
// is unsealed, one "METHOD /path" line each, sorted.
const initOnlyRouteGoldenPath = "testdata/initonly_routes.golden"

// initOnlyProbeMethods are the methods tried, in order, when a path must
// answer 405 to a method the golden does not list for it.
var initOnlyProbeMethods = []string{
	http.MethodPost, http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch,
}

// TestInitOnlyServer_EveryRouteStillExists guards the pre-unseal REST
// surface: the routes InitHandlers binds before the barrier is unsealed.
// The route table must match testdata/initonly_routes.golden line for line,
// and a running InitOnlyServer must, on its loopback HTTP listener and on
// its Unix socket, reach the handler of every listed method and path, answer
// 405 to a method a path does not list, and answer 404 to an unlisted path.
// Edit the golden by hand; there is no -update flag.
//
// Public surface guard: rest-init-route-golden.
func TestInitOnlyServer_EveryRouteStillExists(t *testing.T) {
	built := rest.InitRouteLines()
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

	dir, err := os.MkdirTemp("", "iors")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "p.sock")
	srv := startInitOnly(t, InitOnlyConfig{
		SocketPath:       socket,
		State:            newFakeStateProvider(rest.PlatformStateUninitialized),
		Init:             &fakeInit{resp: &rest.BarrierInitResponse{}},
		Unseal:           &fakeUnseal{resp: &rest.BarrierUnsealResponse{}},
		InitAttemptBurst: 1000,
	})

	unixClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	listeners := []struct {
		name   string
		client *http.Client
		base   string
	}{
		{name: "http", client: http.DefaultClient, base: "http://" + srv.HTTPListenAddr()},
		{name: "unix", client: unixClient, base: "http://platformd"},
	}

	listed := initOnlyGoldenMethods(t)
	for _, l := range listeners {
		for path, methods := range listed {
			for method := range methods {
				code := initOnlyStatus(t, l.client, method, l.base+path)
				if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
					t.Errorf("%s: %s %s answered %d, want it to reach its handler", l.name, method, path, code)
				}
			}
			unlisted := ""
			for _, m := range initOnlyProbeMethods {
				if !methods[m] {
					unlisted = m
					break
				}
			}
			require.NotEmptyf(t, unlisted, "%s lists every probe method", path)
			if code := initOnlyStatus(t, l.client, unlisted, l.base+path); code != http.StatusMethodNotAllowed {
				t.Errorf("%s: %s %s answered %d, want 405", l.name, unlisted, path, code)
			}
		}
		if code := initOnlyStatus(t, l.client, http.MethodGet, l.base+"/api/v1/status"); code != http.StatusNotFound {
			t.Errorf("%s: GET /api/v1/status answered %d, want 404", l.name, code)
		}
	}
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
