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

package arch_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	lowerLayerModule     = "github.com/jeremyhahn/go-xkms"
	lowerLayerRoutesPath = "testdata/lowerlayer/go-xkms.routes"
)

// platformRouteTables are the generated route tables of the platform's
// listeners. Each is held to the router its listener builds by a test in the
// package that owns it.
var platformRouteTables = []string{
	"pkg/api/daemon/testdata/daemon_routes.golden",
	"pkg/api/daemon/testdata/initonly_routes.golden",
	"pkg/webservice/v1/testdata/edge_routes.golden",
	"pkg/webservice/v1/testdata/provisioning_routes.golden",
	"pkg/webservice/v1/testdata/routes.golden",
}

// reservedLowerLayerPrefixes are paths go-xkms serves in a version after the
// pinned one, with everything below them. /api/v1/devices is its registry of
// paired devices (#4161). An entry leaves this list when the recorded route
// table carries it.
var reservedLowerLayerPrefixes = []string{"/api/v1/devices"}

// sharedWithLowerLayer are the paths the platform already served under the
// name of a go-xkms route when this guard was written. The list only shrinks:
// an entry that no longer matches both sides fails the test.
var sharedWithLowerLayer = []string{
	"/api/v1/ca/bundle",
	"/api/v1/ca/crl",
	"/api/v1/ca/sign-csr",
	"/api/v1/capabilities",
	// The platform served this path first, and platformd registers go-xkms's
	// routes on no router of its own. The entry goes with the pin that selects
	// a go-xkms release without that route.
	"/api/v1/cluster/status",
	"/api/v1/piv/slots/{}/generate",
	"/api/v1/piv/slots/{}/import",
	"/api/v1/platform/status",
	"/api/v1/tenants",
	"/api/v1/tenants/{}",
	"/api/v1/tenants/{}/barrier/init",
	"/api/v1/tenants/{}/barrier/status",
	"/api/v1/tenants/{}/barrier/unseal",
	"/api/v1/tenants/{}/quotas",
	"/api/v1/webauthn/login/begin",
	"/api/v1/webauthn/login/finish",
	"/api/v1/webauthn/registration/begin",
	"/api/v1/webauthn/registration/finish",
	"/health",
	"/health/live",
	"/health/ready",
	"/v1/ca/bootstrap",
}

var routeVariable = regexp.MustCompile(`\{[^/]*\}`)

// comparableRoutePath reduces a route template to what decides a clash of two
// routers: variable names, patterns and a trailing slash do not count.
func comparableRoutePath(path string) string {
	path = routeVariable.ReplaceAllString(path, "{}")
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		return trimmed
	}
	return "/"
}

// routeTablePaths returns the comparable paths of a table of "METHOD /path"
// lines, each with the first line that names it. Comment lines are skipped.
func routeTablePaths(table string) map[string]string {
	paths := map[string]string{}
	for _, line := range strings.Split(table, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		_, path, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found {
			continue
		}
		key := comparableRoutePath(path)
		if _, seen := paths[key]; !seen {
			paths[key] = line
		}
	}
	return paths
}

// lowerLayerServes reports whether path belongs to a lower layer.
func lowerLayerServes(lower map[string]string, path string) bool {
	if _, ok := lower[path]; ok {
		return true
	}
	for _, prefix := range reservedLowerLayerPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func readRouteTable(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(raw)
}

// TestNoPlatformRouteHasALowerLayerPath refuses a platform route whose path a
// lower layer serves. One node registers the routes of every module on one
// router and refuses to start when two of them claim a path.
func TestNoPlatformRouteHasALowerLayerPath(t *testing.T) {
	root := moduleRoot(t)
	lower := routeTablePaths(readRouteTable(t, lowerLayerRoutesPath))
	require.NotEmpty(t, lower, "the recorded go-xkms route table is empty")

	shared := map[string]bool{}
	for _, path := range sharedWithLowerLayer {
		shared[path] = false
	}
	for _, table := range platformRouteTables {
		platform := routeTablePaths(readRouteTable(t, filepath.Join(root, table)))
		require.NotEmpty(t, platform, "%s names no route", table)
		for path, line := range platform {
			if !lowerLayerServes(lower, path) {
				continue
			}
			if _, known := shared[path]; known {
				shared[path] = true
				continue
			}
			t.Errorf("%s: %q has the path of a go-xkms route; serve it under a prefix of the platform's own", table, line)
		}
	}
	for path, matched := range shared {
		if !matched {
			t.Errorf("sharedWithLowerLayer lists %s, which the platform and go-xkms no longer share; remove it", path)
		}
	}
}

// TestLowerLayerRouteTableIsOfThePinnedVersion keeps the recorded table
// honest: after a go-xkms bump it must be read again from rest.Routes().
func TestLowerLayerRouteTableIsOfThePinnedVersion(t *testing.T) {
	header, _, _ := strings.Cut(readRouteTable(t, lowerLayerRoutesPath), "\n")
	gomod := readRouteTable(t, filepath.Join(moduleRoot(t), "go.mod"))
	pinned := regexp.MustCompile(`(?m)^\s*(?:require\s+)?` + regexp.QuoteMeta(lowerLayerModule) + `\s+(v\S+)`).FindStringSubmatch(gomod)
	require.NotNil(t, pinned, "go.mod requires no %s", lowerLayerModule)
	require.Equal(t, "# "+lowerLayerModule+" "+pinned[1], header,
		"%s was read from another version: write Method and Pattern of every entry of %s/pkg/api/rest.Routes() to it",
		lowerLayerRoutesPath, lowerLayerModule)
}

// TestLowerLayerServes covers the comparison itself.
func TestLowerLayerServes(t *testing.T) {
	lower := routeTablePaths("# comment line\nGET /api/v1/keys/{id}\nGET /api/v1/users/\n")
	for path, want := range map[string]bool{
		"/api/v1/keys/{key:[0-9]+}":            true,
		"/api/v1/users":                        true,
		"/api/v1/keys":                         false,
		"/api/v1/devices":                      true,
		"/api/v1/devices/{id}/attest":          true,
		"/api/v1/devicesx":                     false,
		"/api/v1/platform/devices":             false,
		"/api/v1/platform/devices/{id}/attest": false,
	} {
		require.Equal(t, want, lowerLayerServes(lower, comparableRoutePath(path)), path)
	}
}
