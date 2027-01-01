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

package testutil

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
)

func noopHandler(http.ResponseWriter, *http.Request) {}

func TestWalkRoutes(t *testing.T) {
	router := mux.NewRouter()
	router.HandleFunc("/api/v1/eab/credentials/{id:[0-9]+}", noopHandler).Methods(http.MethodGet, http.MethodDelete)
	router.HandleFunc("/api/v1/eab/credentials", noopHandler)

	require.Equal(t, []string{
		"DELETE /api/v1/eab/credentials/{id:[0-9]+}",
		"GET /api/v1/eab/credentials",
		"GET /api/v1/eab/credentials/{id:[0-9]+}",
	}, WalkRoutes(t, router), "a route without a method matcher is listed as GET")
}

func TestWalkRoutes_EmptyRouter(t *testing.T) {
	require.Empty(t, WalkRoutes(t, mux.NewRouter()))
}

// registryImagesFixture mounts the shape SetRegistryHandlers builds: a
// subrouter at /api/v1/compute/images and, when withGET is set, a real GET
// handler at the same path.
func registryImagesFixture(withGET bool) *mux.Router {
	router := mux.NewRouter()
	images := router.PathPrefix("/api/v1/compute/images").Subrouter()
	images.HandleFunc("/{name}", noopHandler).Methods(http.MethodDelete)
	if withGET {
		router.HandleFunc("/api/v1/compute/images", noopHandler).Methods(http.MethodGet)
	}
	router.PathPrefix("/").HandlerFunc(noopHandler)
	return router
}

// TestWalkServingRoutes_RemovedHandlerUnderKeptSubrouter is the #3419 case:
// removing the GET handler while its subrouter prefix stays must drop the
// line. WalkRoutes cannot see it, since the bare prefix lists as the same GET.
func TestWalkServingRoutes_RemovedHandlerUnderKeptSubrouter(t *testing.T) {
	with := WalkServingRoutes(t, registryImagesFixture(true))
	without := WalkServingRoutes(t, registryImagesFixture(false))

	require.Equal(t, []string{
		"ANY /",
		"DELETE /api/v1/compute/images/{name}",
		"GET /api/v1/compute/images",
	}, with, "a served route with no method matcher is listed as ANY")
	require.Equal(t, []string{
		"ANY /",
		"DELETE /api/v1/compute/images/{name}",
	}, without, "the subrouter prefix alone serves nothing and is not listed")

	require.Equal(t, WalkRoutes(t, registryImagesFixture(true)), WalkRoutes(t, registryImagesFixture(false)),
		"the fixture reproduces the defect: WalkRoutes keeps the removed GET through the prefix")
}

// TestWalkServingRoutes_HandlerWithoutPathRefused: a route that serves a
// handler on a Host matcher alone has no path template, so the golden walk
// refuses the table with *ErrServedRouteWithoutPath instead of dropping the
// route.
func TestWalkServingRoutes_HandlerWithoutPathRefused(t *testing.T) {
	router := mux.NewRouter()
	router.HandleFunc("/api/v1/compute/images", noopHandler).Methods(http.MethodGet)
	router.Host("app.example.com").Name("vhost").HandlerFunc(noopHandler)

	routes, err := ServingRoutes(router)
	var refused *ErrServedRouteWithoutPath
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "vhost", refused.Name)
	require.Nil(t, routes)
}

func TestClaimPrefix(t *testing.T) {
	require.Equal(t, "bmc", ClaimPrefix("/api/v1/bmc/{profileID}/power"))
	require.Equal(t, "version", ClaimPrefix("/api/v1/version"))
	require.Equal(t, "", ClaimPrefix("/api/v1/"), "an empty remainder has no prefix")
}

func TestDaemonOnlyPrefixOf(t *testing.T) {
	cases := []struct {
		name, path, want string
		ok               bool
	}{
		{"bare prefix", "/api/v1/version", "version", true},
		{"under a prefix", "/api/v1/ceremony/sessions", "ceremony", true},
		{"multi-segment prefix", "/api/v1/kms/keys/k1/export/status", "kms/keys/{id}/export", true},
		{"sibling of a multi-segment prefix", "/api/v1/kms/keys", "", false},
		{"served by both servers", "/api/v1/sdn/gateway/overlay/vteps", "", false},
		{"no entry in its tree", "/api/v1/sdn/gateway/ipam/pools", "", false},
		{"prefix is only a word prefix", "/api/v1/versions", "", false},
		{"shared prefix", "/api/v1/tpm/info", "", false},
		{"outside /api/v1", "/bmc/1/power", "", false},
		{"placeholder entry faces a claim's placeholder", "/api/v1/kms/keys/{id}/export", "kms/keys/{id}/export", true},
		{"placeholder entry faces another placeholder name", "/api/v1/kms/keys/{name}/export", "kms/keys/{id}/export", true},
		{"placeholder entry faces a literal segment", "/api/v1/kms/keys/k1/export", "kms/keys/{id}/export", true},
		{"placeholder entry's sibling", "/api/v1/kms/keys/{name}/versions", "", false},
		{"placeholder entry needs a non-empty segment", "/api/v1/kms/keys//export", "", false},
		{"shorter than a placeholder entry", "/api/v1/kms/keys/{name}", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DaemonOnlyPrefixOf(tc.path)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestMatchClaim(t *testing.T) {
	router := mux.NewRouter()
	router.HandleFunc("/api/v1/eab/credentials/{id:[0-9]+}", noopHandler).Methods(http.MethodGet)
	built := WalkRoutes(t, router)

	route, ok := MatchClaim(router, http.MethodGet, "/api/v1/eab/credentials/{cid}", built)
	require.True(t, ok, "a claim's {cid} facing {id:[0-9]+} must be sent as a value the pattern accepts")
	template, err := route.GetPathTemplate()
	require.NoError(t, err)
	require.Equal(t, "/api/v1/eab/credentials/{id:[0-9]+}", template)

	_, ok = MatchClaim(router, http.MethodPost, "/api/v1/eab/credentials/{cid}", built)
	require.False(t, ok, "a method the route does not serve must not match")
	require.False(t, ClaimResolves(router, http.MethodGet, "/api/v1/eab/missing", built))
}

func TestClaimAlignsWith(t *testing.T) {
	cases := []struct {
		name         string
		claim, route string
		want         bool
	}{
		{"pattern placeholder faces plain one", "GET /api/v1/eab/credentials/{id}", "GET /api/v1/eab/credentials/{id:[0-9]+}", true},
		{"placeholders differ only in name", "POST /api/v1/eab/credentials/{cid}/revoke", "POST /api/v1/eab/credentials/{id:[0-9]+}/revoke", true},
		{"identical literal route", "POST /api/v1/eab/credentials/validate", "POST /api/v1/eab/credentials/validate", true},
		{"different literal segment", "POST /api/v1/eab/credentials/{id}/revoke", "POST /api/v1/eab/credentials/{id:[0-9]+}/used", false},
		{"different method", "DELETE /api/v1/eab/credentials/{id}", "GET /api/v1/eab/credentials/{id:[0-9]+}", false},
		{"different segment count", "GET /api/v1/eab/credentials/{id}", "GET /api/v1/eab/credentials/{id:[0-9]+}/url", false},
		{"placeholder faces literal", "POST /api/v1/eab/credentials/{id}", "POST /api/v1/eab/credentials/validate", false},
		{"literal faces placeholder", "GET /api/v1/eab/credentials/abc", "GET /api/v1/eab/credentials/{id:[0-9]+}", false},
		{"claim without method", "/api/v1/eab/credentials", "GET /api/v1/eab/credentials", false},
		{"route without method", "GET /api/v1/eab/credentials", "/api/v1/eab/credentials", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ClaimAlignsWith(tc.claim, tc.route))
		})
	}
}

func TestConcreteClaim(t *testing.T) {
	built := []string{
		"GET /api/v1/eab/credentials/key/{key}",
		"GET /api/v1/eab/credentials/{id:[0-9]+}",
	}

	require.Equal(t, "/api/v1/eab/credentials/1",
		ConcreteClaim("GET", "/api/v1/eab/credentials/{id}", built),
		"an aligned server route's pattern must pick the value")
	require.Equal(t, "/api/v1/eab/credentials/x",
		ConcreteClaim("DELETE", "/api/v1/eab/credentials/{id}", built),
		"with no aligned route the claim's own template is made concrete")
	require.Equal(t, "/api/v1/eab/credentials/key/x",
		ConcreteClaim("GET", "/api/v1/eab/credentials/key/{key}", built))
}

func TestNormalisePlaceholders(t *testing.T) {
	require.Equal(t, "/api/v1/platform/devices/{}/disable", NormalisePlaceholders("/api/v1/platform/devices/{id:[0-9]+}/disable"))
	require.Equal(t, NormalisePlaceholders("/a/{x}/b/{y}"), NormalisePlaceholders("/a/{id}/b/{port:[0-9]+}"))
	require.NotEqual(t, NormalisePlaceholders("/a/{x}/b"), NormalisePlaceholders("/a/{x}/c"),
		"literal segments must still differ")
}

func TestCov964_WalkRoutes(t *testing.T) {
	noop := func(http.ResponseWriter, *http.Request) {}
	router := mux.NewRouter()
	router.HandleFunc("/v1/items", noop).Methods(http.MethodGet, http.MethodPost)
	router.HandleFunc("/v1/items/{id}", noop).Methods(http.MethodDelete)
	router.HandleFunc("/v1/any", noop)
	// A route with no path template must be skipped, not listed.
	router.MatcherFunc(func(*http.Request, *mux.RouteMatch) bool { return true }).HandlerFunc(noop)

	got := WalkRoutes(t, router)
	want := []string{
		"DELETE /v1/items/{id}",
		"GET /v1/any",
		"GET /v1/items",
		"POST /v1/items",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("WalkRoutes() = %v, want %v", got, want)
	}
}
