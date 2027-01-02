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
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/mux"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/healthprobe"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/routereport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restattestation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/attestation"
	restca "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/ca"
	restcompute "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/compute"
	restdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/device"
	restdns "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/dns"
	resteab "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/eab"
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	restidevid "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/idevid"
	restinvitation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/invitation"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/kms"
	restntp "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/ntp"
	restoverlay "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/overlay"
	restproxy "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/proxy"
	restpxe "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/pxe"
	restregistry "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/registry"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/sdn"
	switchapi "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/switch"
	resttenant "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/tenant"
	resttpm "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/tpm"
	restvpn "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/vpn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Router mounts the versioned API and the host-root surfaces.
var _ router.RootRouter = (*Router)(nil)

type Router struct {
	ca                  trustedca.CACertificateAuthority
	caConfig            *trustedca.CAConfig
	restHandlerRegistry RestHandlerRegistry
	logger              *logging.Logger
	router              *mux.Router
	responseWriter      response.HttpWriter
	serverKeyAttributes *xkmssdk.KeyAttributes
	serviceRegistry     *ServiceRegistry
	// gatedGroups memoises one protected route group per role set. See
	// gated() in authz.go.
	gatedGroups map[string]*mux.Router
	// stubRoutes are the placeholder routes quicbaasStubRoutes adds; the
	// capabilities listing reports them blocked on integration.
	stubRoutes map[*mux.Route]struct{}
	// rootRoutes are the OCI Distribution routes RegisterRootRoutes mounts on the root router; the capabilities listing reports them too (#2063).
	rootRoutes map[*mux.Route]struct{}
	router.WebServiceRouter
}

func NewRouter(
	logger *logging.Logger,
	ca trustedca.CACertificateAuthority,
	caConfig *trustedca.CAConfig,
	serverKeyAttribtues *xkmssdk.KeyAttributes,
	restHandlerRegistry RestHandlerRegistry,
	responseWriter response.HttpWriter) router.RootRouter {

	return &Router{
		ca:                  ca,
		caConfig:            caConfig,
		logger:              logger,
		restHandlerRegistry: restHandlerRegistry,
		serverKeyAttributes: serverKeyAttribtues,
		responseWriter:      responseWriter,
		serviceRegistry:     NewServiceRegistry(logger, responseWriter),
		gatedGroups:         make(map[string]*mux.Router),
	}
}

// Registers all websocket and REST services
// RegisterRootRoutes mounts the surfaces the platform serves at the host
// root rather than under /api/v1: the health probes and the OCI
// Distribution protocol, which its spec fixes at /v2/ (#549).
//
// The probes — GET /health, /health/live and /health/ready — are
// unauthenticated so load balancers and orchestrators can reach them; their
// bodies carry the verdict only, never a component (docs/health/api.md §4).
// The component breakdown stays admin-gated at /api/v1/platform/health.
//
// The registry's authentication method is TPM attestation, so /v2 takes
// the two principals the attestation quote routes take: a machine caller
// admitted by the node's caller-admission policy (mTLS identity chained to
// the platform anchors, then the configured strategy), or an operator
// through the admin chain when no machine identity is presented. A refused
// machine caller is refused, not offered the operator path. Reads and
// writes are gated separately so the read policy can widen on its own.
//
// A nil distribution backend means the registry is not configured on this
// node, and nothing is mounted — the same rule every service router
// applies to a nil service. Anything else that stops the mount is an
// error, never a silent skip.
func (v1Router *Router) RegisterRootRoutes(root *mux.Router) error {
	healthprobe.NewHandlers(v1Router.restHandlerRegistry.HealthRegistry).RegisterRoutes(root)

	backend := v1Router.restHandlerRegistry.OCIDistBackend()
	if backend == nil {
		v1Router.logger.Debug("OCI distribution backend is nil - /v2 not registered")
		return nil
	}
	gate := v1Router.callerGate()
	operator := v1Router.operatorChain(common.ROLE_ADMIN)
	gates := restregistry.OCIDistGates{
		Read:  func(next http.Handler) http.Handler { return gate.Wrap(next, operator) },
		Write: func(next http.Handler) http.Handler { return gate.Wrap(next, operator) },
	}
	var err error
	v1Router.rootRoutes = recordNewRoutes(root, func() {
		err = restregistry.RegisterOCIDistRoutes(root, v1Router.logger, backend, gates,
			restregistry.DefaultOCIDistLimits())
	})
	return err
}

// RegisterEdgeRoutes mounts on root the one API group a public edge
// listener may carry: the ACME server under the versioned prefix, so
// `/api/v1/acme/directory` is the same URL on every surface (#571).
// Nothing else — no console, no other API group, no registry — is
// mounted; the edge surface's remaining routes are the web server's
// virtual hosts and its TLS redirect. It reports whether ACME was
// mounted: a gateway node has no ACME server (the control plane does),
// and its edge is a pure reverse-proxy listener.
func (v1Router *Router) RegisterEdgeRoutes(root *mux.Router, baseURI string) bool {
	if v1Router.restHandlerRegistry.ACMERestService() == nil {
		v1Router.logger.Debug("ACME service is nil - edge surface carries no API route")
		return false
	}
	v1Router.router = root.PathPrefix(baseURI).Subrouter()
	v1Router.gatedGroups = make(map[string]*mux.Router)
	v1Router.acmeRoutes()
	return true
}

// RegisterProvisioningRoutes mounts on root the one route a provisioning
// listener carries: GET {baseURI}/platform/devices/config, the boot-time config fetch
// (#177). The route is unauthenticated by design — its caller is a machine
// still booting with no credential — so it is served only from a listener
// bound inside the isolated provisioning zone, and no other surface mounts
// it. It reports whether the route was mounted: without the device profile
// service there is nothing to deliver.
func (v1Router *Router) RegisterProvisioningRoutes(root *mux.Router, baseURI string) bool {
	profileService := v1Router.restHandlerRegistry.DeviceProfileService()
	if profileService == nil {
		v1Router.logger.Debug("Device profile service is nil - provisioning surface carries no route")
		return false
	}
	restdevice.NewDeviceRouter(
		v1Router.logger,
		v1Router.restHandlerRegistry.ResponseWriter(),
		nil,
		profileService,
	).RegisterConfigRoute(root.PathPrefix(baseURI).Subrouter())
	return true
}

// RegisterCanonicalRoutes mounts on root the unauthenticated trust-bootstrap
// bundle at its canonical root-relative path (GET /v1/ca/bootstrap), in
// addition to the /api/v1-prefixed route RegisterRoutes mounts. The path is
// the go-xkms trust fetcher's DefaultBundlePath, what
// `xkey trust import-platform <host:port>` fetches: a client making first
// contact has no credential and no way to discover the API prefix (#201).
func (v1Router *Router) RegisterCanonicalRoutes(root *mux.Router) {
	restca.NewCARouter(v1Router.logger, v1Router.ca, v1Router.responseWriter).RegisterCanonicalRoutes(root)
}

// ErrUnknownSurface is returned by MountSurface for a surface name that is
// none of SurfaceFull, SurfaceEdge and SurfaceProvisioning; nothing is
// mounted.
type ErrUnknownSurface struct {
	Surface string
}

func (e *ErrUnknownSurface) Error() string {
	return fmt.Sprintf("webservice: unknown listener surface %q: no route mounted", e.Surface)
}

// MountSurface mounts on root the route table a listener of surface carries
// from this router, the one assembly every listener goes through
// (webserver_v1.go buildRoutes):
//
//   - SurfaceEdge: the ACME group under baseURI (RegisterEdgeRoutes);
//   - SurfaceProvisioning: the boot-time config fetch
//     (RegisterProvisioningRoutes);
//   - SurfaceFull: the root routes (health probes and /v2), the canonical
//     trust-bootstrap route, and every API group under baseURI.
//
// Any other surface name is refused with *ErrUnknownSurface and mounts
// nothing: an unrecognised name never falls through to the full
// administrative table.
//
// It reports whether it mounted any route; an edge without ACME or a
// provisioning listener without the device profile service mounts none,
// and the caller decides whether that is a misconfiguration. A root mount
// that fails is returned as an error.
func (v1Router *Router) MountSurface(root *mux.Router, surface, baseURI string) (bool, error) {
	switch surface {
	case SurfaceEdge:
		return v1Router.RegisterEdgeRoutes(root, baseURI), nil
	case SurfaceProvisioning:
		return v1Router.RegisterProvisioningRoutes(root, baseURI), nil
	case SurfaceFull:
		if err := v1Router.RegisterRootRoutes(root); err != nil {
			return false, err
		}
		v1Router.RegisterCanonicalRoutes(root)
		v1Router.RegisterRoutes(root.PathPrefix(baseURI).Subrouter())
		return true, nil
	default:
		return false, &ErrUnknownSurface{Surface: surface}
	}
}

// callerGate builds the machine-caller gate from the node's caller-admission
// policy. With no policy configured the gate hands every request to the
// operator chain; the policy can only narrow who else gets in.
func (v1Router *Router) callerGate() *restattestation.CallerGate {
	rep := v1Router.restHandlerRegistry.AttestationReporting()
	var policy restattestation.CallerPolicy
	if rep != nil && rep.Policy != nil {
		policy = rep.Policy
	}
	return restattestation.NewCallerGate(v1Router.logger, policy, v1Router.responseWriter)
}

func (v1Router *Router) RegisterRoutes(router *mux.Router) {
	v1Router.router = router
	// Protected route groups are per-mux; a router rebuilt onto a fresh
	// mux must not reuse the previous mux's groups.
	v1Router.gatedGroups = make(map[string]*mux.Router)
	v1Router.platformRoutes()
	v1Router.systemRoutes()
	v1Router.authenticationRoutes()
	v1Router.adminClaimRoutes()
	v1Router.webAuthnRoutes()
	v1Router.acmeRoutes()
	v1Router.attestationRoutes()
	v1Router.caRoutes()
	// computeImagesRoutes MUST register before computeRoutes: mux matches
	// in registration order, and when compute is unconfigured its
	// catch-all 503 stub on /compute would otherwise shadow the
	// registry-backed /compute/images surface.
	v1Router.computeImagesRoutes()
	v1Router.computeRoutes()
	v1Router.deviceRoutes()
	v1Router.dnsRoutes()
	v1Router.eabRoutes()
	v1Router.gatewayRoutes()
	v1Router.iamRoutes()
	v1Router.idevidRoutes()
	v1Router.invitationRoutes()
	v1Router.kmsRoutes()
	v1Router.overlayRoutes()
	v1Router.ntpRoutes()
	v1Router.vpnRoutes()
	v1Router.bmcRoutes()
	v1Router.proxyRoutes()
	v1Router.appServiceRoutes()
	v1Router.pxeRoutes()
	v1Router.sdnRoutes()
	v1Router.switchRoutes()
	v1Router.tenantRoutes()
	v1Router.tpmRoutes()
	v1Router.vtpmRoutes()
	// The quicbaas placeholders are recorded as they register so the
	// capabilities listing reports them blocked on integration.
	v1Router.stubRoutes = recordNewRoutes(v1Router.router, v1Router.quicbaasStubRoutes)

	// Always mount /platform/service-registry last so it observes the
	// full set of *Routes() outcomes recorded above. The endpoint is
	// public-but-useful even without auth — it only reports wire state,
	// never sensitive config — so the platform Services tab can show
	// dark surfaces without a token.
	if v1Router.serviceRegistry != nil {
		v1Router.serviceRegistry.RegisterStatusEndpoint(v1Router.router)
	}

	// GET /capabilities lists what this table offers (#2033); it walks
	// the table per request, so it sees every route registered above.
	// Any authenticated caller may read it.
	registerCapabilitiesEndpoint(v1Router.router, v1Router.serviceRegistry,
		v1Router.stubRoutes, v1Router.responseWriter, v1Router.authenticatedOnly(),
		func() map[*mux.Route]struct{} { return v1Router.rootRoutes })
}

// quicbaasStubRoutes registers placeholder GET handlers for QuicBaaS
// surfaces the dashboard probes (Storage Objects, KV, etc.) so the UI
// renders the empty state instead of a "the requested API endpoint
// does not exist" 404 banner. Real QuicBaaS REST surface mounting is
// tracked separately; until then these stubs return empty collections.
// quicbaasStubRoutes mounts the placeholder surfaces the dashboard probes.
// They are gated with the rest of the console's API: a stub that echoes a
// caller's JSON back as a created object is not sensitive today, but these
// are placeholders for real QuicBaaS storage, KV, time-series, vector and
// backup surfaces, and the route table is where the gate is decided. Wiring
// a real backend behind an already-gated route is safe; behind an ungated
// one it publishes the backend.
//
// #165's own table names these and /users/{id}/factors as the ungated set
// registered directly on the v1 router, so gating them is what closes that
// row rather than an expansion of it.
func (v1Router *Router) quicbaasStubRoutes() {
	stub := func(payload map[string]any) func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			v1Router.restHandlerRegistry.ResponseWriter().Success200(w, r, payload)
		}
	}
	// `mutationStub` echoes whatever JSON body the client sent back as
	// the payload (with a generated identifier when one isn't already
	// supplied) so the WebUI's optimistic mutations land on a 200/201
	// rather than a 404. Real QuicBaaS POST/PUT/DELETE wiring is
	// tracked separately; until then this lets the user complete the
	// full create flow with the dialog closing and the table
	// refreshing.
	mutationStub := func(idField string) func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			body := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if idField != "" {
				if _, ok := body[idField]; !ok {
					body[idField] = fmt.Sprintf("stub-%d", time.Now().UnixNano())
				}
			}
			body["created_at"] = time.Now().UTC().Format(time.RFC3339)
			v1Router.restHandlerRegistry.ResponseWriter().Success200(w, r, body)
		}
	}
	deleteStub := func() func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			v1Router.restHandlerRegistry.ResponseWriter().Success200(w, r, map[string]any{"deleted": true})
		}
	}

	// Auth-factor endpoints used by /account/security. The full
	// implementation lives in the IAM service; until that's wired up
	// return an empty factor list so the page can render its empty
	// state instead of an inline 404 alert.
	gated := v1Router.gated(common.ROLE_ADMIN)

	gated.HandleFunc("/users/{id}/factors",
		stub(map[string]any{"factors": []any{}, "total": 0})).Methods("GET")

	gated.HandleFunc("/quicbaas/storage/buckets",
		stub(map[string]any{"buckets": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/storage/buckets",
		mutationStub("name")).Methods("POST")
	gated.HandleFunc("/quicbaas/storage/buckets/{name}",
		deleteStub()).Methods("DELETE")
	gated.HandleFunc("/quicbaas/storage/buckets/{name}/objects",
		stub(map[string]any{"objects": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/storage/buckets/{name}/objects/{object:.*}",
		deleteStub()).Methods("DELETE")

	gated.HandleFunc("/quicbaas/kv",
		stub(map[string]any{"entries": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/kv",
		mutationStub("key")).Methods("POST")
	gated.HandleFunc("/quicbaas/kv/{key}",
		deleteStub()).Methods("DELETE")

	gated.HandleFunc("/quicbaas/timeseries/metrics",
		stub(map[string]any{"metrics": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/timeseries/metrics",
		mutationStub("name")).Methods("POST")

	gated.HandleFunc("/quicbaas/vector/collections",
		stub(map[string]any{"collections": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/vector/collections",
		mutationStub("name")).Methods("POST")
	gated.HandleFunc("/quicbaas/vector/namespaces",
		stub(map[string]any{"namespaces": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/vector/namespaces",
		mutationStub("name")).Methods("POST")

	gated.HandleFunc("/quicbaas/backup/snapshots",
		stub(map[string]any{"snapshots": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/backup/snapshots",
		mutationStub("id")).Methods("POST")
	gated.HandleFunc("/quicbaas/backups",
		stub(map[string]any{"backups": []any{}, "total": 0})).Methods("GET")
	gated.HandleFunc("/quicbaas/backups",
		mutationStub("id")).Methods("POST")
}

// authMiddleware resolves the single inbound authentication seam every
// protected route shares. Precedence:
//  1. Broker platform-token validator (pure-validator inbound path) when
//     JWT.PlatformToken.Enabled — validates broker-issued, JWKS-published,
//     DPoP-bound tokens (iss/aud/exp + cnf.jkt) and maps scp -> RBAC +
//     tenant_id -> RLS.
//  2. Legacy locally minted JWT handler.
//
// Both publish the verified identity as an iam.IAMSession in the request
// context, which is what the RBAC route guards read. The WebAuthn handler
// is deliberately NOT a candidate: its Verify is a pass-through that
// authenticates nothing (see webauthn.WebAuthnRestHandler.Verify).
func (v1Router *Router) authMiddleware() middleware.AuthMiddleware {
	if platformToken := v1Router.restHandlerRegistry.PlatformTokenMiddleware(); platformToken != nil {
		return platformToken
	}
	return v1Router.restHandlerRegistry.JSONWebTokenHandler()
}

func (v1Router *Router) systemRoutes() {
	authMiddleware := v1Router.authMiddleware()
	systemRouter := router.NewSystemRouter(
		v1Router.logger,
		v1Router.ca,
		v1Router.caConfig,
		v1Router.serverKeyAttributes,
		v1Router.restHandlerRegistry.JSONWebTokenHandler(),
		authMiddleware,
		v1Router.router,
		v1Router.responseWriter,
		v1Router.restHandlerRegistry.TPM())
	systemRouter.RegisterRoutes(v1Router.router)
}

// adminClaimRoutes mounts the one-time platform-admin claim ceremony. Its
// routes are pre-auth by necessity — no session can exist before the
// system admin has been claimed — and are protected instead by the
// firstboot certificate proof (docs/auth/architecture.md §Admin claim).
func (v1Router *Router) adminClaimRoutes() {
	handler := v1Router.restHandlerRegistry.AdminClaimRestHandler()
	if handler == nil {
		v1Router.logger.Debug("Admin claim handler is nil - admin claim routes not registered")
		return
	}
	handler.RegisterRoutes(v1Router.router)
}

func (v1Router *Router) authenticationRoutes() {
	registrationRouter := router.NewAuthenticationRouter(
		v1Router.restHandlerRegistry.JSONWebTokenHandler())
	registrationRouter.RegisterRoutes(v1Router.router)
}

func (v1Router *Router) webAuthnRoutes() {
	webAuthnService := v1Router.restHandlerRegistry.WebAuthnRestService()
	if webAuthnService == nil {
		v1Router.logger.Debug("WebAuthn not configured - WebAuthn routes not registered")
		return
	}
	webAuthnRouter := router.NewWebAuthnRouter(
		v1Router.restHandlerRegistry.JSONWebTokenHandler(),
		webAuthnService)
	webAuthnRouter.RegisterRoutes(v1Router.router)
}

func (v1Router *Router) acmeRoutes() {
	if v1Router.restHandlerRegistry.ACMERestService() == nil {
		return
	}
	acmeRouter := router.NewACMERouter(
		v1Router.restHandlerRegistry.ACMERestService())
	acmeRouter.RegisterRoutes(v1Router.router)
}

// caRoutes mounts the CA surface in two halves. Certificate issuance,
// revocation and the issued-certificate inventory require an authenticated
// admin; the CA's own chain, its CRL and the trust-bootstrap fetch stay
// public because the clients that need them have no credential yet, or
// because the material is already published in every TLS handshake. The
// division and its justification live on the two RegisterRoutes methods.
//
// The service-registry 503 stub for an unconfigured CA stays on the
// ungated router: it reports only that the surface is dark, which is
// exactly what the deliberately public /platform/service-registry already
// reports.
func (v1Router *Router) caRoutes() {
	v1Router.serviceRegistry.requireService(
		v1Router.router, "ca", "/ca", v1Router.ca,
		func() {
			kmsClient, _, _, _ := v1Router.restHandlerRegistry.KMSSDKClients()
			caRouter := restca.NewCARouter(
				v1Router.logger,
				v1Router.ca,
				v1Router.responseWriter).WithKMS(issuance.ClientKMS(kmsClient))
			// Renew and verify are served by the same CA service gRPC
			// serves; without it they answer 503.
			if server := v1Router.restHandlerRegistry.CAServiceServer(); server != nil {
				caRouter.WithService(server)
			}
			if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
				caRouter.SetScopeAuthorizer(scoped)
			}
			caRouter.RegisterPublicRoutes(v1Router.router)
			caRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) deviceRoutes() {
	deviceHandler := v1Router.restHandlerRegistry.DeviceRestHandler()
	configDeliveryHandler := v1Router.restHandlerRegistry.ConfigDeliveryHandler()

	// Wire the TemplateCRUDHandler for the legacy /device/templates routes
	// if both template and profile services are available.
	var templateHandler device.TemplateCRUDHandler
	templateService := v1Router.restHandlerRegistry.DeviceTemplateService()
	profileService := v1Router.restHandlerRegistry.DeviceProfileService()
	deviceService := v1Router.restHandlerRegistry.DeviceService()
	// Every template and profile route, the seeder's included, gets the
	// services held to the caller's tenant; the unheld ones go no further.
	if profileService != nil {
		profileService = device.NewTenantProfileService(profileService, v1Router.restHandlerRegistry.TenantID(), nil)
	}
	if templateService != nil {
		templateService = device.NewTenantTemplateService(templateService, v1Router.restHandlerRegistry.TenantID(), nil)
	}
	if templateService != nil && profileService != nil {
		templateHandler = device.NewTemplateHandler(
			v1Router.logger,
			v1Router.restHandlerRegistry.ResponseWriter(),
			templateService,
			profileService,
			deviceService,
		)
	}

	// Wire the DeviceCRUDHandler for device profile CRUD endpoints.
	var crudHandler device.DeviceCRUDHandler
	if profileService != nil || deviceService != nil {
		crudHandler = device.NewCRUDHandler(
			v1Router.logger,
			v1Router.restHandlerRegistry.ResponseWriter(),
			deviceService,
			profileService,
		)
	}

	// Device attestation verification delegates to the in-process
	// DeviceService gRPC implementation, so REST, gRPC, Unix, QUIC and MCP
	// all answer from one verifier (#226). A nil service yields a nil
	// handler and the route is simply not registered — an absent capability
	// should not look like a broken one.
	attestHandler := device.NewAttestHandler(
		v1Router.logger,
		v1Router.restHandlerRegistry.ResponseWriter(),
		v1Router.restHandlerRegistry.DeviceServiceServer(),
	)

	// The attestation-certificate record verb (#473) delegates to the same
	// in-process DeviceService so every transport runs one fail-closed
	// preflight.
	attestCertHandler := device.NewAttestCertHandler(
		v1Router.logger,
		v1Router.restHandlerRegistry.ResponseWriter(),
		v1Router.restHandlerRegistry.DeviceServiceServer(),
	)
	// Operator Enable/Disable Device (#250) delegates to the same in-process
	// DeviceService, so REST enforces what every other transport enforces.
	lifecycleHandler := device.NewLifecycleHandler(
		v1Router.logger,
		v1Router.restHandlerRegistry.ResponseWriter(),
		v1Router.restHandlerRegistry.DeviceServiceServer(),
	)

	// A diskless node's per-boot delivery (#690) runs the same verifier as
	// attestHandler, behind the node's IDevID instead of an operator role.
	bootHandler := v1Router.restHandlerRegistry.DeviceBootHandler()

	if deviceHandler == nil && configDeliveryHandler == nil && templateHandler == nil && crudHandler == nil && attestHandler == nil && bootHandler == nil {
		v1Router.logger.Debug("Device, config delivery, template, and CRUD handlers are nil - device routes not registered")
		return
	}

	deviceRouter, err := router.NewDeviceRouter(
		v1Router.restHandlerRegistry.MTLSMiddleware(),
		deviceHandler,
		crudHandler,
		templateHandler,
		configDeliveryHandler,
		attestHandler,
	)
	if err != nil {
		// Routes without a handler would nil-dereference on first request
		// (#320); register none rather than a broken half.
		v1Router.logger.Error(err, "Device routes not registered: the device, profile and template services are required")
		return
	}
	deviceRouter.SetAttestCertHandler(attestCertHandler)
	deviceRouter.SetLifecycleHandler(lifecycleHandler)
	deviceRouter.SetBootHandler(bootHandler)
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		deviceRouter.SetScopeAuthorizer(scoped)
	}
	// Split by principal. Device and profile CRUD, templates, profile
	// assignment and the provisioning SESSION surface are operator work and
	// take the admin gate. The machine-facing half — the mTLS-verified
	// /device/{profile,activate,heartbeat,boot} and the EAB-authenticated
	// /provisioning/{config,config/nonce,sign} plus the client's session
	// poll — stays off it: a machine at boot has no operator session, and
	// several of those routes run before it holds any platform credential.
	deviceRouter.RegisterMachineFacingRoutes(v1Router.router)
	// The bootstrap seeder holds the system administrator's client
	// certificate and no token, so the routes it calls take a gate that also
	// admits that certificate. For every other caller it is the admin gate.
	seederGate := v1Router.seederGated()
	deviceRouter.SetCreateProfileGroup(seederGate)
	deviceRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))

	// Register bootstrap seeder routes at /platform/devices/templates.
	// These use a simplified request format consumed by the bootstrap seeder,
	// and take the admin gate and device:write as every other template write
	// does.
	// Its GET /platform/devices/config is not mounted here: only the provisioning
	// surface carries it (RegisterProvisioningRoutes, #177).
	if templateService != nil && profileService != nil {
		seederRouter := restdevice.NewDeviceRouter(
			v1Router.logger,
			v1Router.restHandlerRegistry.ResponseWriter(),
			templateService,
			profileService,
		)
		if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
			seederRouter.SetScopeAuthorizer(scoped)
		}
		seederRouter.RegisterRoutes(seederGate)
	}
}

// dnsRoutes mounts /dns when a DNS backend is configured. The routes call
// the DNSService gRPC server, so REST and gRPC share one service path and one
// wire shape.
func (v1Router *Router) dnsRoutes() {
	dnsService := v1Router.restHandlerRegistry.DNSService()
	v1Router.serviceRegistry.requireService(
		v1Router.router, "dns", "/dns", dnsService,
		func() {
			dnsRouter := restdns.NewDNSRouter(
				v1Router.logger,
				v1Router.restHandlerRegistry.DNSServiceServer(),
				v1Router.responseWriter)
			// Authoritative zone and record CRUD plus DNSSEC signing.
			// Zone contents are the platform's internal name map, so the
			// reads are gated with the writes.
			dnsRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) attestationRoutes() {
	server := v1Router.restHandlerRegistry.AttestationServiceServer()
	if server == nil {
		v1Router.logger.Debug("Attestation service server is nil - attestation routes not registered")
		return
	}
	r := restattestation.NewAttestationServerRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	// Gated (#387): the manifest, verify and workload-collect routes take
	// the admin gate. The two QUOTE-PRODUCING routes (/host, /quote) make
	// this node's TPM sign the caller's nonce; they are what the reporting
	// collector dials (#226), so they carry two principals: an operator
	// through the same admin chain, or a machine caller admitted by the
	// node's caller-admission policy (mTLS identity chained to the platform
	// anchors, then the configured strategy). A refused machine caller is
	// refused — it is not offered the operator path as a second chance.
	// With no policy configured the routes are operator-only, exactly as
	// before #226; the policy can only narrow who else gets in.
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
	rep := v1Router.restHandlerRegistry.AttestationReporting()
	gate := v1Router.callerGate()
	r.RegisterQuoteRoutes(v1Router.router, gate, v1Router.operatorChain(common.ROLE_ADMIN))

	// The node's own clock trust state (#509), on the same gate and for
	// the same principal: the collector records it beside the verdict, so
	// a report from a machine that cannot place itself in time says so.
	// It is a read of state the health surface already publishes — no
	// secret, and no mutation; the privileged clock verbs stay on the
	// operator-gated NTP surface.
	var clock restattestation.ClockReader
	if rep != nil && rep.Clock != nil {
		clock = rep.Clock
	}
	restattestation.NewClockRouter(clock, v1Router.responseWriter).
		RegisterRoutes(v1Router.router, gate, v1Router.operatorChain(common.ROLE_ADMIN))

	// The effective caller policy, so an operator sees what is enforced.
	restattestation.NewCallersRouter(rep, v1Router.responseWriter).
		RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))

	// Reports (#226 slices B/E): cached verdicts with their age and the
	// operator "attest now" trigger, which enqueues collection with the
	// collector and never quotes. Admin-gated: a report is a security
	// verdict about a machine and the trigger spends TPM time.
	restattestation.NewReportsRouter(v1Router.logger, rep, v1Router.responseWriter).
		RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))

	// Device verdicts (#709): the long-poll StreamDeviceVerdicts rides on
	// over HTTP. Admin-gated like the reports; the session's tenant decides
	// which devices' verdicts the caller sees.
	restattestation.NewVerdictsRouter(v1Router.restHandlerRegistry.AttestationVerdicts(), v1Router.responseWriter).
		RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))

	// Events surface — distinct from the proto-defined manifest /
	// quote / collect surfaces. Wired from the platform attestation
	// store so the WebUI's /attestation/eventlogs page renders the
	// enrollment timeline.
	if reader := v1Router.restHandlerRegistry.AttestationEventReader(); reader != nil {
		eventsRouter := restattestation.NewEventsRouter(
			v1Router.logger,
			reader,
			v1Router.responseWriter)
		eventsRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
	}
}

// computeRoutes mounts /api/v1/compute/{vms,containers,...} backed by
// the in-process ComputeService gRPC server. On nodes where the compute
// orchestrator is not configured (e.g. a control plane without a
// container runtime) the surface answers a structured 503 through the
// service registry — per the loud-failure policy and the documented
// contract in docs/compute/api.md — instead of a raw 404.
// computeImagesRoutes registers before this one (mux matches in
// registration order) AND /compute/images is carved out of the 503
// stub, so the registry-owned surface is never shadowed — not even for
// methods its routes don't declare, which mux would otherwise let fall
// through to the method-agnostic stub.
func (v1Router *Router) computeRoutes() {
	server := v1Router.restHandlerRegistry.ComputeServiceServer()
	v1Router.serviceRegistry.requireService(
		v1Router.router,
		"compute",
		"/compute",
		server,
		func() {
			r := restcompute.NewComputeRouter(
				v1Router.logger,
				server,
				v1Router.responseWriter)
			if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
				r.SetScopeAuthorizer(scoped)
			}
			// VM and container lifecycle: create, delete, start, stop,
			// reboot, migrate, snapshot and restore, disk attach/detach,
			// container exec and attestation. Reads are gated with the
			// writes — the VM and container inventory is the tenant
			// workload map.
			r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
		"/compute/images",
	)
}

// computeImagesRoutes mounts /api/v1/compute/images backed by the
// OCI artifact registry adapter. The registry is wired by the daemon
// boot path; here we just look it up and either install handlers or
// register a structured-503 stub via the service registry so callers
// see "registry not configured" instead of a 404.
func (v1Router *Router) computeImagesRoutes() {
	svc := v1Router.restHandlerRegistry.RegistryService()
	v1Router.serviceRegistry.requireService(
		v1Router.router,
		"registry",
		"/compute/images",
		svc,
		func() {
			r := restregistry.NewRouter(
				v1Router.logger,
				svc,
				v1Router.responseWriter)
			// The platform-curated image surface: push, delete and the
			// image inventory. This is NOT the OCI Distribution surface —
			// /v2 is mounted at the host root by webserver_v1 and carries
			// its own attestation-based authentication, which is why it is
			// not gated here.
			r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) eabRoutes() {
	server := v1Router.restHandlerRegistry.EABServiceServer()
	if server == nil {
		v1Router.logger.Debug("EAB service server is nil - EAB routes not registered")
		return
	}
	r := resteab.NewEABRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	// ACME External Account Binding credentials: create, revoke, delete.
	// An EAB credential is a bearer secret that authorises certificate
	// issuance, so the whole surface is credential-bearing.
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
}

// gatewayRoutes mounts the gateway's operator routes under /gateway and
// /sdn/gateway/{ipam,overlay} and the routes gatewayd calls with its
// certificate.
//
// The gateway, its telemetry and its address pools belong to the deployment,
// not to one tenant. Every operator route needs the admin role, then the
// system tenant, then the sdn scope of its RPC, as on gRPC. A guard that
// cannot be built mounts none of the operator routes. Without the platform
// token middleware no scope authorizer is set and every operator route
// answers 403, so the capabilities listing reports them unavailable.
func (v1Router *Router) gatewayRoutes() {
	mountOperator := v1Router.gatewayOperatorMount()

	server := v1Router.restHandlerRegistry.GatewayServiceServer()
	if server != nil {
		// BGP announce and withdraw, IPAM allocate and release, gateway
		// mode. These are operator controls over routing and addressing;
		// an anonymous announce is a route hijack.
		operatorRoutes := recordNewRoutes(v1Router.gated(common.ROLE_ADMIN), func() {
			mountOperator(restgateway.NewGatewayRouter(
				v1Router.logger,
				server,
				v1Router.responseWriter))
		})
		v1Router.recordGatewayBackendChecks(server, operatorRoutes)

		// Full IPAM pool CRUD under /sdn/gateway/ipam — the WebUI's
		// Networking → IPAM contract (docs/sdn/ipam). Registered here,
		// before sdnRoutes, so an unconfigured-SDN 503 stub on /sdn can
		// never shadow it (gated() is a path-matcher-less subrouter of
		// v1Router.router, so registration order on the parent is
		// preserved and mux still matches in that order).
		mountOperator(restgateway.NewIPAMRouter(
			v1Router.logger,
			server,
			v1Router.responseWriter))

		// Before sdnRoutes for the same reason as the IPAM routes. The
		// telemetry store is wired after this router is built, so each
		// capabilities listing asks the service whether it has one.
		vteps := mountOperator(restgateway.NewVTEPRouter(
			v1Router.logger,
			server,
			v1Router.responseWriter))
		if v1Router.serviceRegistry != nil {
			v1Router.serviceRegistry.recordBackendCheck(gatewayTelemetryService, func(ctx context.Context) bool {
				return isServiceNotConfigured(errOf(server.ListGatewaySnapshots(ctx, &platformv1.ListGatewaySnapshotsRequest{})))
			}, vteps...)
		}

		v1Router.gatewayStatusRoutes(server)
	} else {
		v1Router.logger.Debug("Gateway service server is nil - gateway service routes not registered")
	}

	// Control-plane endpoints (state cache + telemetry ingestion +
	// desired-config pull) are independent of the in-process
	// GatewayService gRPC implementation — they let a separate
	// gatewayd process report into the CP. Wired unconditionally so
	// the structured loud-failure envelope surfaces when the store
	// isn't configured.
	store, cfgSource := v1Router.restHandlerRegistry.GatewayControlPlane()
	if store != nil || cfgSource != nil {
		cp := restgateway.NewControlPlane(
			v1Router.logger,
			store,
			cfgSource,
			v1Router.responseWriter)
		cp.SetVPNLeaseSink(v1Router.restHandlerRegistry.GatewayVPNLeases())
		// The control plane is split by PRINCIPAL, not by verb. The
		// operator half (the fleet-wide /gateway/state surface) takes the
		// operator checks; the gatewayd-facing half authenticates itself
		// with a verified mTLS client certificate and binds the request's
		// gateway_id to that certificate, so it must stay off the role
		// gate or every gateway in the fleet stops reporting. See the two
		// methods' own documentation.
		cp.RegisterGatewayFacingRoutes(v1Router.router)
		mountOperator(cp)
	}
}

// gatewayOperatorMountable is a gateway router whose operator routes check the
// system tenant and their scope.
type gatewayOperatorMountable interface {
	SetSystemTenantGuard(func(http.Handler) http.Handler)
	SetScopeAuthorizer(middleware.ScopeAuthorizer)
	RegisterRoutes(*mux.Router)
}

// gatewayOperatorMount returns the function that mounts a gateway router's
// operator routes behind the admin gate with the system tenant guard and the
// scope authorizer, and returns the routes it mounted.
func (v1Router *Router) gatewayOperatorMount() func(gatewayOperatorMountable) []*mux.Route {
	_, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"Gateway operator routes not registered: the RBAC guard could not be built")
		return func(gatewayOperatorMountable) []*mux.Route { return nil }
	}
	systemTenant := guard.RequireTenant(v1Router.restHandlerRegistry.TenantID())
	scoped, hasScopes := v1Router.authMiddleware().(middleware.ScopeAuthorizer)
	return func(r gatewayOperatorMountable) []*mux.Route {
		r.SetSystemTenantGuard(systemTenant)
		if hasScopes {
			r.SetScopeAuthorizer(scoped)
		}
		group := v1Router.gated(common.ROLE_ADMIN)
		mounted := slices.Collect(maps.Keys(recordNewRoutes(group, func() { r.RegisterRoutes(group) })))
		if !hasScopes && v1Router.serviceRegistry != nil {
			v1Router.serviceRegistry.recordUnavailable("platform-token", mounted...)
		}
		return mounted
	}
}

// recordGatewayBackendChecks makes the capabilities listing report the
// status and mode routes of routes as not configured on a node with no
// gateway, and the BGP routes on a node with no BGP speaker. The status RPC
// of each backend is asked for every listing, and only a
// SERVICE_NOT_CONFIGURED answer disables its routes: a gateway or speaker
// that is stopped or does not answer leaves them enabled. The other routes
// need neither backend and get no check.
func (v1Router *Router) recordGatewayBackendChecks(server platformv1.GatewayServiceServer, routes map[*mux.Route]struct{}) {
	if v1Router.serviceRegistry == nil {
		return
	}
	var gateway, bgp []*mux.Route
	for route := range routes {
		template, err := route.GetPathTemplate()
		if err != nil {
			continue
		}
		switch {
		case strings.HasSuffix(template, "/gateway/status"), strings.HasSuffix(template, "/gateway/mode"):
			gateway = append(gateway, route)
		case strings.Contains(template, "/gateway/bgp/"):
			bgp = append(bgp, route)
		}
	}
	v1Router.serviceRegistry.recordBackendCheck(gatewayService, func(ctx context.Context) bool {
		return isServiceNotConfigured(errOf(server.GetGatewayStatus(ctx, &platformv1.GetGatewayStatusRequest{})))
	}, gateway...)
	v1Router.serviceRegistry.recordBackendCheck(gatewayBGPService, func(ctx context.Context) bool {
		return isServiceNotConfigured(errOf(server.GetBGPStatus(ctx, &platformv1.GetBGPStatusRequest{})))
	}, bgp...)
}

// gatewayStatusRoutes mounts the load balancer VIP routes, the NAT64 status
// and the datapath and conntrack counters under /sdn/gateway/{lb,nat64,perf},
// at the paths and with the JSON the daemon REST stack serves. Like the IPAM
// routes they register before sdnRoutes, whose unconfigured-SDN 503 stub on
// /sdn would otherwise hide them.
//
// The load balancer, NAT64 translator and datapath are one shared gateway
// with no tenant filter: operator work behind the admin gate, then the
// system tenant, so an admin of another tenant is refused, then the route's
// scope as on gRPC (sdn:read for the reads, sdn:write to add a VIP or
// replace its backends, sdn:delete to remove one), so an admin token
// limited to sdn:read cannot change a VIP. A guard that cannot be built
// mounts none of the routes. Without the platform token middleware no
// scope authorizer is set and every route answers 403, so the capabilities
// listing reports them unavailable. A backend absent on this node (load
// balancer, NAT64 translator or perf counters) answers SERVICE_NOT_CONFIGURED
// and the listing reports its routes not configured.
func (v1Router *Router) gatewayStatusRoutes(server platformv1.GatewayServiceServer) {
	_, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"Gateway load balancer, NAT64 and perf routes not registered: the RBAC guard could not be built")
		return
	}
	systemTenant := guard.RequireTenant(v1Router.restHandlerRegistry.TenantID())
	scoped, hasScopes := v1Router.authMiddleware().(middleware.ScopeAuthorizer)
	admit := func(next http.Handler) http.Handler {
		return systemTenant(sdnMethodScope(scoped, next))
	}

	// The datapath child behind a backend may start after this process and
	// without the service, so its status RPC is asked for each capabilities
	// listing. Only a SERVICE_NOT_CONFIGURED answer disables the routes; a
	// child that cannot be reached leaves them enabled.
	routers := []struct {
		name   string
		status func(context.Context) error
		routes interface {
			SetSystemTenantGuard(func(http.Handler) http.Handler)
			RegisterRoutes(*mux.Router)
		}
	}{
		{
			name: gatewayLBService,
			status: func(ctx context.Context) error {
				return errOf(server.GetLBStatus(ctx, &platformv1.GetLBStatusRequest{}))
			},
			routes: restgateway.NewLBRouter(v1Router.logger, server, v1Router.responseWriter),
		},
		{
			name: gatewayNAT64Service,
			status: func(ctx context.Context) error {
				return errOf(server.GetNAT64Status(ctx, &platformv1.GetNAT64StatusRequest{}))
			},
			routes: restgateway.NewNAT64Router(v1Router.logger, server, v1Router.responseWriter),
		},
		{
			name: gatewayPerfService,
			status: func(ctx context.Context) error {
				return errOf(server.GetPerfDatapath(ctx, &platformv1.GetPerfDatapathRequest{}))
			},
			routes: restgateway.NewPerfRouter(v1Router.logger, server, v1Router.responseWriter),
		},
	}
	for _, r := range routers {
		r.routes.SetSystemTenantGuard(admit)
		group := v1Router.gated(common.ROLE_ADMIN)
		routes := recordNewRoutes(group, func() { r.routes.RegisterRoutes(group) })
		if v1Router.serviceRegistry == nil {
			continue
		}
		mounted := slices.Collect(maps.Keys(routes))
		if !hasScopes {
			v1Router.serviceRegistry.recordUnavailable("platform-token", mounted...)
		}
		v1Router.serviceRegistry.recordBackendCheck(r.name, func(ctx context.Context) bool {
			return isServiceNotConfigured(r.status(ctx))
		}, mounted...)
	}
}

// sdnMethodScope admits to next a caller holding the sdn scope of the
// request's method, as the gateway RPC behind each load balancer, NAT64 and
// perf route needs on gRPC: sdn:read to read, sdn:write to add or replace,
// sdn:delete to remove. With no authorizer (the legacy JWT handler, whose
// role-only session carries no scopes), and for any other method, it fails
// closed with 403.
func sdnMethodScope(authorizer middleware.ScopeAuthorizer, next http.Handler) http.Handler {
	forbidden := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	})
	if authorizer == nil {
		return forbidden
	}
	byMethod := map[string]http.Handler{
		http.MethodGet:    authorizer.RequireScope("sdn:read")(next),
		http.MethodPost:   authorizer.RequireScope("sdn:write")(next),
		http.MethodPut:    authorizer.RequireScope("sdn:write")(next),
		http.MethodDelete: authorizer.RequireScope("sdn:delete")(next),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if h, ok := byMethod[req.Method]; ok {
			h.ServeHTTP(w, req)
			return
		}
		forbidden.ServeHTTP(w, req)
	})
}

// The gateway backends the capabilities listing names when one is absent
// on this node.
const (
	gatewayLBService    = "gateway-load-balancer"
	gatewayNAT64Service = "gateway-nat64"
	gatewayPerfService  = "gateway-perf"
	gatewayService      = "gateway"
	gatewayBGPService   = "gateway-bgp"
	// gatewayTelemetryService is the store of the reports gateways push.
	gatewayTelemetryService = "gateway-telemetry"
)

// errOf drops the response of an RPC whose error alone is wanted.
func errOf[T any](_ T, err error) error { return err }

func (v1Router *Router) idevidRoutes() {
	server := v1Router.restHandlerRegistry.IDevIDServiceServer()
	if server == nil {
		v1Router.logger.Debug("IDevID service server is nil - IDevID routes not registered")
		return
	}
	r := restidevid.NewIDevIDRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	// The node's own IDevID and IAK: generate, delete, CSR, certificate
	// install and delete, and activate-credential. This is the identity
	// every other node authenticates this one by.
	// They take the admin gate, registered after the chain route below.
	//
	// The certificate chain needs idevid:read, as on gRPC. Any authenticated
	// caller with that scope may read it, whatever its roles. The first
	// matching route answers, so this one is registered before RegisterRoutes
	// attaches the chain behind the admin gate as well. The legacy JWT handler
	// carries no scopes, so under it the admin gate alone decides.
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		r.SetScopeAuthorizer(scoped)
		chain := v1Router.router.NewRoute().Subrouter()
		chain.Use(v1Router.authenticatedOnly()...)
		r.RegisterChainRoute(chain)
	}
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
}

func (v1Router *Router) invitationRoutes() {
	server := v1Router.restHandlerRegistry.InvitationServiceServer()
	if server == nil {
		v1Router.logger.Debug("Invitation service server is nil - invitation routes not registered")
		return
	}
	r := restinvitation.NewInvitationRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	// Split by principal. The five tenant-admin routes resolve their tenant
	// and inviter from the verified session and take the admin gate; the two
	// invitee-facing routes authenticate by the invitation token itself and
	// must stay off it, because an invitee has no platform session by
	// construction. See the two methods' own documentation, and #171 for the
	// unverified decoders the gated half used to rely on.
	r.RegisterInviteeRoutes(v1Router.router)
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
}

func (v1Router *Router) overlayRoutes() {
	server := v1Router.restHandlerRegistry.OverlayServiceServer()
	// A daemon without an overlay controller still builds the service;
	// its routes go dark (503, not-configured) rather than listing live.
	var svc any = server
	if server == nil {
		svc = nil
	} else if c, ok := server.(interface{ Configured() bool }); ok && !c.Configured() {
		svc = nil
	}
	v1Router.serviceRegistry.requireService(
		v1Router.router, "overlay", "/overlay", svc,
		func() {
			r := restoverlay.NewOverlayRouter(
				v1Router.logger,
				server,
				v1Router.responseWriter)
			// VXLAN overlay: VNI create and delete, VTEP and tunnel inventory.
			// A VNI is a tenant's layer-2 isolation boundary.
			r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) ntpRoutes() {
	server := v1Router.restHandlerRegistry.NTPServiceServer()
	// The daemon always builds the NTP service; without an `ntp:` section it
	// has no backend and answers every RPC with Unavailable. Its routes go
	// dark (503, not-configured) so the capabilities listing does not offer
	// ops the node cannot serve.
	var svc any = server
	if server == nil {
		svc = nil
	} else if c, ok := server.(interface{ Configured() bool }); ok && !c.Configured() {
		svc = nil
	}
	v1Router.serviceRegistry.requireService(
		v1Router.router, "ntp", "/ntp", svc,
		func() {
			r := restntp.NewNTPRouter(
				v1Router.logger,
				server,
				v1Router.responseWriter)
			// POST /ntp/step forces a clock correction. A node whose clock is
			// wrong fails attestation, ACME issuance and token validation without
			// any of those failures naming the clock (docs/ntp/user.md), which
			// makes an anonymous stepper a denial-of-service primitive.
			r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) vpnRoutes() {
	server := v1Router.restHandlerRegistry.VPNServiceServer()
	if server == nil {
		v1Router.logger.Debug("VPN service server is nil - VPN routes not registered")
		return
	}
	r := restvpn.NewVPNRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		r.SetScopeAuthorizer(scoped)
	}
	// Enrolling or revoking a peer decides which devices reach the
	// management network, and a posture policy decides which of them stay
	// there: operator work behind the admin gate, then vpn:read, vpn:write
	// or vpn:admin per route, as on gRPC, QUIC and MCP.
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
}

// bmcRoutes mounts /api/v1/bmc over the daemon's BMC REST handler (#2039),
// with the route table the daemon REST listener serves. Power, boot, media,
// provisioning, certificate and user control of bare metal is operator work
// behind the admin gate, then each route's bmc: scope, as on gRPC, QUIC and
// MCP; without a scope authorizer every route answers 403.
func (v1Router *Router) bmcRoutes() {
	handler := v1Router.restHandlerRegistry.BMCRestHandler()
	if handler == nil {
		v1Router.logger.Debug("BMC REST handler is nil - BMC routes not registered")
		return
	}
	_, sessions, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"BMC routes not registered: the RBAC guard could not be built")
		return
	}
	scopes := scopeRouteGuard{}
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		scopes.authorizer = scoped
	}
	// BMC profiles carry no tenant: they are system resources, so only
	// sessions of the system tenant reach them.
	guard := systemTenantScopeGuard{
		scopes:       scopes,
		systemTenant: sessions.RequireTenant(v1Router.restHandlerRegistry.TenantID()),
	}
	provisionRoutes := bmcwebsvc.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN), handler, guard)
	// The provision handlers answer 503 until a bare metal backend is
	// wired, so capabilities must not list those routes as enabled.
	if !handler.ProvisioningConfigured() && v1Router.serviceRegistry != nil {
		v1Router.serviceRegistry.recordUnavailable("baremetal", provisionRoutes...)
	}
}

// proxyRoutes mounts the ProxyService routes on /api/v1/proxy (#2061), the
// surface the web SDK's client.proxy calls.
func (v1Router *Router) proxyRoutes() {
	server := v1Router.restHandlerRegistry.ProxyServiceServer()
	if server == nil {
		v1Router.logger.Debug("Proxy service server is nil - proxy routes not registered")
		return
	}
	_, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"Proxy routes not registered: the RBAC guard could not be built")
		return
	}
	r := restproxy.NewRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	scoped, hasScopes := v1Router.authMiddleware().(middleware.ScopeAuthorizer)
	if hasScopes {
		r.SetScopeAuthorizer(scoped)
	}
	// The reverse-proxy routes, pools and zone matrix decide what reaches
	// which backend and are one platform-wide store with no tenant filter:
	// operator work behind the admin gate, then the system tenant, then
	// proxy:read, proxy:write or proxy:delete per route, as on gRPC, QUIC
	// and MCP.
	r.SetSystemTenantGuard(guard.RequireTenant(v1Router.restHandlerRegistry.TenantID()))
	group := v1Router.gated(common.ROLE_ADMIN)
	routes := recordNewRoutes(group, func() { r.RegisterRoutes(group) })
	// Without the platform token middleware no scope authorizer is set and
	// every proxy route fails closed with 403 (requireScope), so the
	// capabilities listing must not offer them as enabled.
	if !hasScopes && v1Router.serviceRegistry != nil {
		for route := range routes {
			v1Router.serviceRegistry.recordUnavailable("platform-token", route)
		}
	}
}

// appServiceRoutes mounts /cache, /scheduler, /messaging and /object-storage
// over the daemon's Cache, Scheduler, Messaging and ObjectStorage servers,
// with the route table the daemon REST listener serves. Like the VPN routes
// they are operator work behind the admin gate, then each route's cache:,
// scheduler:, messaging: or objectstorage: scope, as on gRPC, QUIC and MCP.
func (v1Router *Router) appServiceRoutes() {
	servers := v1Router.restHandlerRegistry.AppServiceServers()
	if servers.Cache == nil && servers.Scheduler == nil && servers.Messaging == nil && servers.ObjectStorage == nil {
		v1Router.logger.Debug("Application service servers are nil - cache, scheduler, messaging and object storage routes not registered")
		return
	}
	guard := scopeRouteGuard{}
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		guard.authorizer = scoped
	}
	restapi.NewAppServiceHandlers(servers, guard, v1Router.logger.Slog()).
		RegisterVersionedRoutes(v1Router.gated(common.ROLE_ADMIN))
}

// scopeRouteGuard checks an application service route's scope with the
// platform token middleware. Without one the guard fails closed: every
// guarded route answers 403, since a role-only session (the legacy JWT
// handler) carries no scopes to check (#1990).
type scopeRouteGuard struct {
	authorizer middleware.ScopeAuthorizer
}

func (g scopeRouteGuard) Require(scope string, next http.HandlerFunc) http.HandlerFunc {
	if g.authorizer == nil {
		return func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		}
	}
	return g.authorizer.RequireScope(scope)(next).ServeHTTP
}

// systemTenantScopeGuard checks the system tenant, then the route's scope.
// Without a tenant check it fails closed: every guarded route answers 403.
type systemTenantScopeGuard struct {
	scopes       scopeRouteGuard
	systemTenant func(http.Handler) http.Handler
}

func (g systemTenantScopeGuard) Require(scope string, next http.HandlerFunc) http.HandlerFunc {
	if g.systemTenant == nil {
		return func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		}
	}
	return g.systemTenant(g.scopes.Require(scope, next)).ServeHTTP
}

func (v1Router *Router) pxeRoutes() {
	server := v1Router.restHandlerRegistry.PXEServiceServer()
	if server == nil {
		v1Router.logger.Debug("PXE service server is nil - PXE routes not registered")
		return
	}
	r := restpxe.NewPXERouter(
		v1Router.logger,
		server,
		v1Router.responseWriter,
		v1Router.restHandlerRegistry.PXEWebhookEnabled())
	r.SetWebhookSecret(v1Router.restHandlerRegistry.PXEWebhookSecret())
	// Split by principal. Service controls and the device lifecycle —
	// authorize, quarantine, retry, state — are operator work and take the
	// admin gate, then per route the pxe:* scope its RPC takes on gRPC. The
	// install-completion webhook stays off both because its caller is a
	// booting node; it is mounted only when the operator enabled it, and
	// then admits only a report HMAC-signed with pxe.ServiceConfig's
	// WebhookSecret (#240).
	//
	// The provisioning gateway's device reports (register, state, install
	// complete) under /provisioning/devices/{mac}: the admin gate, then
	// provisioning:write per route, as on gRPC. The install-complete report
	// is the webhook's operation behind a credential, so it does not widen
	// #238.
	//
	// Under the legacy JWT handler, which carries roles and no scopes, the
	// role gate alone applies (docs/ipxe/api.md §5).
	if scoped, ok := v1Router.authMiddleware().(middleware.ScopeAuthorizer); ok {
		r.SetScopeAuthorizer(scoped)
	}
	r.RegisterMachineFacingRoutes(v1Router.router)
	_, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"PXE operator and gateway routes not registered: the RBAC guard could not be built")
		return
	}
	// The PXE device store is platform-wide with no tenant filter, so the
	// operator and gateway routes admit only the system tenant (#1896 Codex
	// r10), as the proxy routes do. A REST session binds no tenant the
	// servicer's guard could read.
	r.SetSystemTenantGuard(guard.RequireTenant(v1Router.restHandlerRegistry.TenantID()))
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
	r.RegisterGatewayRoutes(v1Router.gated(common.ROLE_ADMIN))
}

func (v1Router *Router) tenantRoutes() {
	server := v1Router.restHandlerRegistry.TenantServiceServer()
	if server == nil {
		v1Router.logger.Debug("Tenant service server is nil - tenant routes not registered")
		return
	}
	// The admin gate #165 mounted says the CALLER is an administrator. It
	// cannot say they administer the tenant they named, and every route under
	// /{id} takes its target tenant from the URL — so a tenant-scoped admin
	// would reach any other tenant's quotas, DEK and barrier by changing a
	// path segment (#234). These guards close that.
	_, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"Tenant routes not registered: the RBAC guard could not be built")
		return
	}
	r, err := resttenant.NewTenantRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter,
		resttenant.Authorization{
			// The caller's own tenant, or the system tenant acting as the
			// control plane. Both are legitimate here and neither existing
			// guard expresses the disjunction: RequireOwnTenant alone would
			// deny the system admin that platformctl drives this surface as,
			// and RequireTenant(system) alone would deny a tenant reading
			// itself, which docs/auth/architecture.md §6c says this surface
			// is for.
			RequireOwnTenantOrSystem: guard.RequireOwnTenantOrSystem(
				v1Router.restHandlerRegistry.TenantID(),
				func(r *http.Request) string { return mux.Vars(r)["id"] }),
			// Listing, creating and syncing are inherently cross-tenant; a
			// tenant admin must not enumerate or create tenants with the
			// role they hold inside their own.
			RequireSystemTenant: guard.RequireTenant(
				v1Router.restHandlerRegistry.TenantID()),
			// The lookup by name applies the rule every other transport
			// applies (#304): the session's tenant resolves its own name,
			// the system tenant any.
			RequireOwnTenantNameOrSystem: guard.RequireOwnTenantNameOrSystem(
				v1Router.restHandlerRegistry.TenantID(),
				resttenant.NameResolver(server)),
		})
	if err != nil {
		v1Router.logger.Error(err, "Tenant routes not registered")
		return
	}
	// Tenant lifecycle, quotas, the per-tenant DEK and the per-tenant
	// barrier. Every route is an administrative operation on tenancy state,
	// so the whole subtree keeps the admin gate as well.
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
	if v1Router.serviceRegistry == nil {
		return
	}
	for _, f := range r.Features() {
		v1Router.serviceRegistry.recordBackendCheck(f.Name,
			func(context.Context) bool { return !f.Configured() }, f.Routes...)
	}
}

func (v1Router *Router) tpmRoutes() {
	server := v1Router.restHandlerRegistry.TPMServiceServer()
	if server == nil {
		v1Router.logger.Debug("TPM service server is nil - TPM routes not registered")
		return
	}
	r := resttpm.NewTPMRouter(
		v1Router.logger,
		server,
		v1Router.responseWriter)
	// The host TPM: provision and clear, EK/SRK/AK creation and deletion,
	// seal/unseal, NVRAM definition and writes. Reads are gated with the
	// writes — the event log, PCR banks and NVRAM contents describe the
	// platform's measured state, which is exactly what an attacker
	// preparing to forge a quote wants.
	r.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
}

func (v1Router *Router) iamRoutes() {
	iamClient, pepClient := v1Router.restHandlerRegistry.IAMClients()
	if iamClient == nil {
		v1Router.logger.Debug("IAM service client is nil - IAM routes not registered")
		return
	}
	// IAM is the platform's administration surface. It is registered only
	// when the authentication seam and the RBAC guards are both available;
	// otherwise the routes stay unregistered rather than being published
	// without a gate.
	authenticate, guard, err := v1Router.authorization()
	if err != nil {
		v1Router.logger.Error(err,
			"IAM routes not registered: the authentication seam or RBAC guard could not be built")
		return
	}
	iamRouter, err := restiam.NewIAMRouter(
		v1Router.logger,
		iamClient,
		pepClient,
		v1Router.responseWriter,
		restiam.Authorization{
			Authenticate: authenticate,
			RequireAdmin: guard.RequireRoles(common.ROLE_ADMIN),
			// The platform's operating tenant IS the firstboot system
			// tenant (pkg/app adopts it), so it is the control-plane
			// tenant this guard admits.
			RequireSystemTenant: guard.RequireTenant(v1Router.restHandlerRegistry.TenantID()),
			// The IAM handlers give the URL's {tenant} precedence over the
			// session's, and a flat route names its tenant in the
			// tenant_id query, so the tenant a request NAMES has to be
			// the caller's own.
			RequireOwnTenant: guard.RequireOwnTenant(restiam.RequestedTenant),
		})
	if err != nil {
		v1Router.logger.Error(err, "IAM routes not registered")
		return
	}
	// The console builds its own IAM router, so it needs the daemon's
	// token verifier too; without one the verify route answers 503.
	if v := v1Router.restHandlerRegistry.IAMTokenVerifier(); v != nil {
		iamRouter.SetTokenVerifier(v)
	}
	iamRouter.RegisterRoutes(v1Router.router)
}

func (v1Router *Router) kmsRoutes() {
	keyMgmt, crypto, dek, secrets := v1Router.restHandlerRegistry.KMSSDKClients()
	if keyMgmt == nil && crypto == nil && dek == nil && secrets == nil {
		v1Router.logger.Debug("KMS SDK clients are nil - KMS routes not registered")
		return
	}
	kmsRouter := kms.NewKMSRouter(
		v1Router.logger,
		keyMgmt,
		crypto,
		dek,
		secrets,
		v1Router.responseWriter)
	// The KMS clients are the daemon's, bound to the platform's own key
	// namespace: behind the admin gate, only the system tenant reaches them
	// (#2849 Codex P0; docs/SPEC.md tenant row). A tenant administrator holds
	// the admin role inside their own tenant and must not operate the
	// platform's keys. The guard sits on the subrouter the KMS routes are
	// mounted on; when it cannot be built, that subrouter refuses every
	// request (fail closed).
	mount := v1Router.gated(common.ROLE_ADMIN).NewRoute().Subrouter()
	if _, guard, err := v1Router.authorization(); err != nil {
		// Logger.Error drops its trailing arguments: the diagnostic
		// docs/kms/api.md names goes in the message itself.
		v1Router.logger.Errorf(
			"KMS routes refuse every request: the RBAC guard could not be built: %v", err)
		mount.Use(v1Router.denyAll(err))
	} else {
		mount.Use(mux.MiddlewareFunc(guard.RequireTenant(v1Router.restHandlerRegistry.TenantID())))
	}
	// Keys, DEKs, secrets, and the crypto operations that use them —
	// encrypt, decrypt, sign. The whole surface is credential-bearing.
	// A route whose backing SDK client is not configured answers 503: the
	// capability listing reports it disabled under that client's name, so a
	// partially configured server offers only what it serves.
	routereport.Mount(mount, func(service string, route *mux.Route) {
		v1Router.serviceRegistry.recordUnavailable("kms-"+service, route)
	}, kmsRouter.RegisterRoutes)
}

func (v1Router *Router) sdnRoutes() {
	sdnService := v1Router.restHandlerRegistry.SDNService()
	v1Router.serviceRegistry.requireService(
		v1Router.router, "sdn", "/sdn", sdnService,
		func() {
			sdnRouter := sdn.NewSDNRouter(
				v1Router.logger,
				sdnService,
				v1Router.restHandlerRegistry.ResponseWriter())
			// The network topology needs sdn:read, as on gRPC.
			scoped, hasScopes := v1Router.authMiddleware().(middleware.ScopeAuthorizer)
			if hasScopes {
				sdnRouter.SetScopeAuthorizer(scoped)
			}
			// Any authenticated caller with that scope may read it,
			// whatever its roles.
			topology := v1Router.router.NewRoute().Subrouter()
			topology.Use(v1Router.authenticatedOnly()...)
			sdnRouter.RegisterTopologyRoutes(topology)
			// Bridge, port, flow and VLAN mutation. Flow rules ARE the
			// network policy this platform enforces; an anonymous caller
			// that can add one can route around every other control.
			sdnRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
			// Without the platform token middleware the topology route
			// answers 403, so the capabilities listing must not offer it.
			if !hasScopes {
				v1Router.serviceRegistry.recordUnavailable("platform-token", topology.Get(sdn.TopologyRoute))
			}
		},
	)
}

func (v1Router *Router) switchRoutes() {
	switchService := v1Router.restHandlerRegistry.SwitchService()
	v1Router.serviceRegistry.requireService(
		v1Router.router, "switch", "/switches", switchService,
		func() {
			switchRouter := switchapi.NewSwitchRouter(
				v1Router.logger,
				switchService,
				v1Router.restHandlerRegistry.ResponseWriter())
			// Physical switch port control: VLAN assignment, enable and
			// disable. Moving a port between VLANs moves a machine between
			// network zones.
			switchRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) vtpmRoutes() {
	vtpmService := v1Router.restHandlerRegistry.VTPMService()
	v1Router.serviceRegistry.requireService(
		v1Router.router, "vtpm", "/vtpm", vtpmService,
		func() {
			vtpmRouter := vtpm.NewVTPMRouter(
				v1Router.logger,
				vtpmService,
				v1Router.restHandlerRegistry.ResponseWriter())
			// vTPM bundles carry the sealed state of a guest's virtual
			// TPM; create, import, export and delete are all privileged.
			vtpmRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
		},
	)
}

func (v1Router *Router) platformRoutes() {
	// The platform service surface owns /platform/service-registry —
	// the very endpoint operators consult to see this status. Don't
	// register the catch-all 503 stub for it; otherwise an
	// unconfigured platform router would mask the status endpoint.
	platformRouter := v1Router.restHandlerRegistry.PlatformRestRouter()
	if platformRouter == nil {
		if v1Router.serviceRegistry != nil {
			v1Router.serviceRegistry.markUnconfigured("platform", "/platform",
				"platform service not configured by daemon — /platform/service-registry remains available; other /platform/* routes are dark")
		}
		v1Router.logger.Warnf("Platform router is nil - /platform routes not registered (but /platform/service-registry is still wired)")
		return
	}
	// The whole /platform subtree requires an authenticated admin: config
	// read and reload, snapshot capture and rollback, service start/stop/
	// restart, and the structured log query and live stream. Unlike /ca
	// this needs no public half — every /platform caller in the tree is the
	// console, which authenticates, and the health feature's documented
	// load-balancer integration uses the unversioned /health on the
	// daemon's own listener rather than anything under /api/v1/platform.
	//
	// The component-by-component health breakdown is gated with the rest
	// deliberately: which subsystem is degraded is useful to an attacker
	// choosing where to push, and an anonymous caller that only needs
	// liveness has /api/v1/status.
	//
	// /platform/service-registry is NOT part of this: it is registered
	// separately on the ungated router (RegisterRoutes, below) under its
	// own pre-existing decision, so the console can show dark surfaces
	// before login.
	platformRouter.RegisterRoutes(v1Router.gated(common.ROLE_ADMIN))
	if v1Router.serviceRegistry != nil {
		v1Router.serviceRegistry.markConfigured("platform", "/platform")
		// The writes that answer 503 without a backend are listed
		// not-configured, so the console does not offer them.
		for route, name := range platformRouter.UnavailableRoutes() {
			v1Router.serviceRegistry.recordUnavailable(name, route)
		}
	}
}
