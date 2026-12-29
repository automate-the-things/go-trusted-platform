// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// decodeCapabilities reads the platform envelope and indexes the
// capability entries by op.
func decodeCapabilities(t *testing.T, rec *httptest.ResponseRecorder) map[string]Capability {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	var envelope struct {
		Payload CapabilitiesResponse `json:"payload"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&envelope))
	require.NotEmpty(t, envelope.Payload.Capabilities, "an empty listing proves nothing")
	out := make(map[string]Capability, len(envelope.Payload.Capabilities))
	for _, c := range envelope.Payload.Capabilities {
		_, dup := out[c.Op]
		require.Falsef(t, dup, "op %q listed twice", c.Op)
		out[c.Op] = c
	}
	return out
}

// capabilitiesFixture builds a v1 table the way RegisterRoutes does: a
// configured service, a service whose backend is nil (turned off in the
// config) and a stub route, then the capabilities listing over it.
func capabilitiesFixture(t *testing.T) *mux.Router {
	t.Helper()
	logger := testLogger()
	writer := response.NewResponseWriter(logger, nil)
	services := NewServiceRegistry(logger, writer)

	root := mux.NewRouter()
	api := root.PathPrefix("/api/v1").Subrouter()
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	services.requireService(api, "ntp", "/ntp", struct{}{}, func() {
		api.HandleFunc("/ntp/status", ok).Methods(http.MethodGet)
		api.HandleFunc("/ntp/servers", ok).Methods(http.MethodPost, http.MethodDelete)
	})
	services.requireService(api, "dns", "/dns", nil, func() {
		t.Fatal("a nil dns backend must not register its routes")
	})

	stubs := recordNewRoutes(api, func() {
		api.HandleFunc("/quicbaas/kv", ok).Methods(http.MethodGet)
	})

	registerCapabilitiesEndpoint(api, services, stubs, writer, nil, nil)
	return root
}

func getCapabilities(t *testing.T, router http.Handler) map[string]Capability {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil))
	return decodeCapabilities(t, rec)
}

func TestCapabilities_ReturnsJSONListing(t *testing.T) {
	caps := getCapabilities(t, capabilitiesFixture(t))
	for op, c := range caps {
		require.NotEmpty(t, c.Kind, "op %q has no kind", op)
		if c.Enabled {
			require.Emptyf(t, c.Reason, "enabled op %q carries a reason", op)
		} else {
			require.NotEmptyf(t, c.Reason, "disabled op %q carries no reason", op)
		}
	}
}

func TestCapabilities_RegisteredRouteIsEnabled(t *testing.T) {
	caps := getCapabilities(t, capabilitiesFixture(t))

	for _, op := range []string{
		"GET /api/v1/ntp/status",
		"POST /api/v1/ntp/servers",
		"DELETE /api/v1/ntp/servers",
	} {
		c, found := caps[op]
		require.Truef(t, found, "registered route %q is missing from the listing", op)
		require.Truef(t, c.Enabled, "registered route %q is listed disabled: %s", op, c.Reason)
		require.Equal(t, CapabilityKindRoute, c.Kind)
		require.Equal(t, "ntp", c.Service)
	}

	svc, found := caps["ntp"]
	require.True(t, found, "the configured ntp service is missing")
	require.Equal(t, CapabilityKindService, svc.Kind)
	require.True(t, svc.Enabled)
}

func TestCapabilities_ServiceOffInConfigIsDisabled(t *testing.T) {
	caps := getCapabilities(t, capabilitiesFixture(t))

	svc, found := caps["dns"]
	require.True(t, found, "a service turned off in the config must still be listed")
	require.Equal(t, CapabilityKindService, svc.Kind)
	require.False(t, svc.Enabled)
	require.Equal(t, "not-configured: dns", svc.Reason)

	// The 503 catch-alls requireService mounts for the dark service are
	// listed under it, disabled with the same reason.
	darkRoutes := 0
	for op, c := range caps {
		if c.Kind != CapabilityKindRoute || c.Service != "dns" {
			continue
		}
		darkRoutes++
		require.Falsef(t, c.Enabled, "dark dns route %q listed enabled", op)
		require.Equal(t, "not-configured: dns", c.Reason)
	}
	require.NotZero(t, darkRoutes, "the dark dns surface lists no routes")
}

func TestCapabilities_StubRoutesAreBlockedOnIntegration(t *testing.T) {
	caps := getCapabilities(t, capabilitiesFixture(t))

	c, found := caps["GET /api/v1/quicbaas/kv"]
	require.True(t, found)
	require.False(t, c.Enabled)
	require.Equal(t, CapabilityReasonBlockedIntegration, c.Reason)
}

// The real table: the endpoint is mounted by RegisterRoutes, refuses an
// anonymous caller and lists the platform for an authenticated one.
func TestCapabilities_RegisterRoutesRequiresAnAuthenticatedCaller(t *testing.T) {
	anonymous := newGatedTestRouter(t, &testHandlerRegistry{tokenHandler: &anonymousAuth{}})
	require.Equal(t, http.StatusUnauthorized,
		probe(anonymous, http.MethodGet, "/api/v1/capabilities"))

	authed := newGatedTestRouter(t, &testHandlerRegistry{tokenHandler: &sessionAuth{}})
	caps := getCapabilities(t, authed)

	self, found := caps["GET /api/v1/capabilities"]
	require.True(t, found, "the listing omits its own route")
	require.True(t, self.Enabled)

	stub, found := caps["GET /api/v1/quicbaas/kv"]
	require.True(t, found, "the quicbaas stub routes are missing")
	require.False(t, stub.Enabled)
	require.Equal(t, CapabilityReasonBlockedIntegration, stub.Reason)
}

// ownershipFixture mounts the production gateway and sdn routes with the
// SDN service nil and the gateway configured, plus a nil-backend platform
// service beside the always-mounted /platform/service-registry endpoint.
func ownershipFixture(t *testing.T) *mux.Router {
	t.Helper()
	logger := testLogger()
	writer := response.NewResponseWriter(logger, nil)
	root := mux.NewRouter()
	api := root.PathPrefix("/api/v1").Subrouter()
	v1Router := &Router{
		logger:         logger,
		responseWriter: writer,
		router:         api,
		restHandlerRegistry: &fakeSDNGatewayRegistry{
			gateway: &platformv1.UnimplementedGatewayServiceServer{},
			writer:  writer,
		},
		serviceRegistry: NewServiceRegistry(logger, writer),
	}
	v1Router.gatewayRoutes()
	v1Router.sdnRoutes()
	v1Router.serviceRegistry.RegisterStatusEndpoint(api)
	v1Router.serviceRegistry.requireService(api, "platform", "/platform", nil, func() {
		t.Fatal("a nil platform backend must not register its routes")
	})
	registerCapabilitiesEndpoint(api, v1Router.serviceRegistry, nil, writer, nil, nil)
	return root
}

func TestCapabilities_GatewayIPAMEnabledWhenSDNIsNil(t *testing.T) {
	caps := getCapabilities(t, ownershipFixture(t))

	ipam := 0
	for op, c := range caps {
		if c.Kind != CapabilityKindRoute || !strings.Contains(op, " /api/v1/sdn/gateway/ipam/") {
			continue
		}
		ipam++
		require.Truef(t, c.Enabled, "gateway IPAM route %q listed disabled (%s)", op, c.Reason)
		require.Empty(t, c.Reason)
	}
	require.NotZero(t, ipam, "the gateway IPAM routes are missing")
}

func TestCapabilities_ServiceRegistryEnabledWhenPlatformIsNil(t *testing.T) {
	caps := getCapabilities(t, ownershipFixture(t))

	status, found := caps["GET /api/v1/platform/service-registry"]
	require.True(t, found, "/platform/service-registry is missing")
	require.Truef(t, status.Enabled, "/platform/service-registry listed disabled (%s)", status.Reason)
}

func TestCapabilities_UnavailableHandlerRoutesStayDisabled(t *testing.T) {
	caps := getCapabilities(t, ownershipFixture(t))

	for _, name := range []string{"sdn", "platform"} {
		dark := 0
		for op, c := range caps {
			if c.Kind != CapabilityKindRoute || c.Reason != CapabilityReasonNotConfigured+name {
				continue
			}
			dark++
			require.Falsef(t, c.Enabled, "dark %s route %q listed enabled", name, op)
			require.Equal(t, name, c.Service)
		}
		require.NotZerof(t, dark, "the %s 503 catch-alls are not listed not-configured", name)
	}
}

// TestCapabilities_PlatformWritesDisabledWithoutBackends pins that the
// platform writes which answer 503 while their backend is nil are listed
// not-configured, so the console does not render controls that always fail.
func TestCapabilities_PlatformWritesDisabledWithoutBackends(t *testing.T) {
	caps := getCapabilities(t, newGatedTestRouter(t, &testHandlerRegistry{tokenHandler: &sessionAuth{}}))

	for op, name := range map[string]string{
		"PUT /api/v1/platform/config/sections/{section}": "platform-config-update",
		"POST /api/v1/platform/config/reload":            "platform-config-reload",
		"POST /api/v1/platform/shutdown":                 "platform-shutdown",
	} {
		c, found := caps[op]
		require.Truef(t, found, "platform route %q is missing from the listing", op)
		require.Falsef(t, c.Enabled, "unwired platform route %q is listed enabled", op)
		require.Equal(t, CapabilityReasonNotConfigured+name, c.Reason)
	}
}

// unwiredProvisioningBMCHandler is a BMC REST handler built without a
// BaremetalService: every BMC route is served, but provisioning is not.
type unwiredProvisioningBMCHandler struct {
	countingBMCHandler
}

func (h *unwiredProvisioningBMCHandler) ProvisioningConfigured() bool { return false }

func TestCapabilities_BMCProvisionUnwiredIsNotConfigured(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		bmcHandler:   &unwiredProvisioningBMCHandler{},
	})
	caps := getCapabilities(t, router)

	const provision = "/api/v1/bmc/{profileID:[0-9]+}/provision"
	for _, op := range []string{"POST " + provision, "GET " + provision} {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled without a bare metal backend", op)
		require.Equal(t, CapabilityReasonNotConfigured+"baremetal", c.Reason)
	}

	media, found := caps["POST /api/v1/bmc/{profileID:[0-9]+}/virtual-media"]
	require.True(t, found, "the virtual media route is missing from the capabilities")
	require.True(t, media.Enabled, "virtual media must stay enabled when only provisioning is unwired")
}

// Every proxy route answers 403 through requireScope unless the auth
// middleware checks scopes (the platform token middleware), so without a
// scope authorizer the capabilities listing must not offer them.
func TestCapabilities_ProxyRoutesWithoutAScopeAuthorizerAreNotConfigured(t *testing.T) {
	const base = "/api/v1/proxy"
	ops := []string{
		"GET " + base + "/routes",
		"POST " + base + "/routes",
		"GET " + base + "/routes/{id}",
		"PUT " + base + "/routes/{id}",
		"DELETE " + base + "/routes/{id}",
		"GET " + base + "/pools",
		"POST " + base + "/pools",
		"GET " + base + "/pools/{id}",
		"PUT " + base + "/pools/{id}",
		"DELETE " + base + "/pools/{id}",
		"GET " + base + "/config",
		"GET " + base + "/status",
		"POST " + base + "/reload",
		"GET " + base + "/zone-matrix",
	}

	t.Run("role-only auth", func(t *testing.T) {
		router := newGatedTestRouter(t, &testHandlerRegistry{
			tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		})
		caps := getCapabilities(t, router)
		for _, op := range ops {
			c, found := caps[op]
			require.Truef(t, found, "%s is missing from the capabilities", op)
			require.Falsef(t, c.Enabled, "%s is listed enabled although every caller gets 403", op)
			require.Equalf(t, CapabilityReasonNotConfigured+"platform-token", c.Reason, "%s reason", op)
		}
	})

	t.Run("scope authorizer", func(t *testing.T) {
		router := newGatedTestRouter(t, &testHandlerRegistry{
			tokenHandler: &allScopesSessionAuth{sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"}},
		})
		caps := getCapabilities(t, router)
		for _, op := range ops {
			c, found := caps[op]
			require.Truef(t, found, "%s is missing from the capabilities", op)
			require.Truef(t, c.Enabled, "%s must be enabled under a scope authorizer (reason %q)", op, c.Reason)
		}
	})
}

// The gateway routes that need a gateway, and those that need a BGP speaker.
var (
	gatewayBackendOps = []string{
		"GET /api/v1/gateway/status",
		"POST /api/v1/gateway/mode",
	}
	gatewayBGPBackendOps = []string{
		"GET /api/v1/gateway/bgp/status",
		"GET /api/v1/gateway/bgp/peers",
		"GET /api/v1/gateway/bgp/prefixes",
		"POST /api/v1/gateway/bgp/prefixes",
		"DELETE /api/v1/gateway/bgp/prefixes",
	}
)

// requireGatewayCapabilities checks every operator route of the gateway in
// the listing: the status and mode routes are off when noGateway is set, the
// BGP routes when noSpeaker is set, and all others are on.
func requireGatewayCapabilities(t *testing.T, router http.Handler, noGateway, noSpeaker bool) {
	t.Helper()
	off := map[string]string{}
	if noGateway {
		for _, op := range gatewayBackendOps {
			off[op] = "gateway"
		}
	}
	if noSpeaker {
		for _, op := range gatewayBGPBackendOps {
			off[op] = "gateway-bgp"
		}
	}
	caps := getCapabilities(t, router)
	for _, tc := range gatewayOperatorRouteTable {
		c, found := caps[tc.route]
		require.Truef(t, found, "%s is missing from the capabilities", tc.route)
		service, disabled := off[tc.route]
		if !disabled {
			require.Truef(t, c.Enabled, "%s is listed disabled (%s)", tc.route, c.Reason)
			continue
		}
		require.Falsef(t, c.Enabled, "%s is listed enabled without its backend", tc.route)
		require.Equal(t, CapabilityReasonNotConfigured+service, c.Reason, tc.route)
		require.Equal(t, service, c.Service, tc.route)
	}
}

func TestGatewayCapabilities_NoGatewayDisablesStatusAndMode(t *testing.T) {
	router := gatewayScopedAdmin(t, &countingGatewayServer{absent: "gateway"}, gatewaySDNScopes...)
	requireGatewayCapabilities(t, router, true, false)
}

func TestGatewayCapabilities_NoSpeakerDisablesBGPOnly(t *testing.T) {
	router := gatewayScopedAdmin(t, &countingGatewayServer{absent: "bgp"}, gatewaySDNScopes...)
	requireGatewayCapabilities(t, router, false, true)
}

// A gateway and a speaker that do not answer keep their routes on; the
// next listing after they answer that the node lacks them turns the routes
// off.
func TestGatewayCapabilities_StoppedBackendStaysEnabled(t *testing.T) {
	gw := &countingGatewayServer{absent: "gateway,bgp"}
	gw.unreachable.Store(true)
	router := gatewayScopedAdmin(t, gw, gatewaySDNScopes...)
	requireGatewayCapabilities(t, router, false, false)

	gw.unreachable.Store(false)
	requireGatewayCapabilities(t, router, true, true)
}

// On a node with neither a gateway nor a speaker only their own routes are
// off: the pool, allocation and state routes stay on.
func TestGatewayCapabilities_PoolsAndStateStayEnabled(t *testing.T) {
	router := gatewayScopedAdmin(t, &countingGatewayServer{absent: "gateway,bgp"}, gatewaySDNScopes...)
	requireGatewayCapabilities(t, router, true, true)

	caps := getCapabilities(t, router)
	for _, op := range []string{
		"GET /api/v1/gateway/ipam/pools",
		"POST /api/v1/gateway/ipam/allocations",
		"POST /api/v1/sdn/gateway/ipam/pools",
		"GET /api/v1/gateway/state",
		"GET /api/v1/gateway/state/{id}",
	} {
		require.Truef(t, caps[op].Enabled, "%s is listed disabled (%s)", op, caps[op].Reason)
	}
}
