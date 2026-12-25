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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	grpccreds "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/reporting"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// Route-table-only backends. Each embeds the interface it stands in for and
// implements nothing: the setters below only register routes, and no request
// is served, so no method is ever called.
type (
	routeTableConfigDelivery struct{ configdelivery.RestHandler }
	routeTableBMC            struct{ bmcwebsvc.RestHandler }
	routeTableDevices        struct{ restapi.DeviceServiceInterface }
	routeTableProfiles       struct {
		restapi.ProfileServiceInterface
	}
	routeTableOverlay struct {
		restapi.OverlayServiceInterface
	}
	routeTableOverlayController struct{ OverlayControllerInterface }
	routeTableCA                struct {
		quicbaasca.CACertificateAuthority
	}
	routeTableVTPM             struct{ vtpm.VTPMService }
	routeTableDeviceService    struct{ device.DeviceService }
	routeTableDeviceProfiles   struct{ device.DeviceProfileService }
	routeTableDeviceTemplates  struct{ device.DeviceTemplateService }
	routeTableAttestationCache struct{ reporting.Viewer }
)

// daemonRouteTable builds a daemon REST server with every route-mounting
// setter wired in the daemon's order (the KMS router with no backend), and
// returns it with its built table.
func daemonRouteTable(t *testing.T, guard *restapi.ScopeGuard) (*RESTServer, []string) {
	t.Helper()
	return daemonRouteTableWithKMS(t, guard, nil)
}

// daemonRouteTableWithKMS builds the same route table as daemonRouteTable,
// with kms behind the webservice KMS router (SetKMSRouter) the daemon mounts
// before the legacy KMS handlers, so a test can have /api/v1/kms/* requests
// answered. A nil kms mounts the router with no backend.
func daemonRouteTableWithKMS(t *testing.T, guard *restapi.ScopeGuard, kms kmsclient.Client) (*RESTServer, []string) {
	t.Helper()
	s := daemonRouteServer(t)
	src := daemonRESTCoreSources(t)
	src.KMS = &PlatformKMSBackend{kmsClient: kms}
	routes := daemonRESTRoutes(t)
	routes.Core = newRESTCoreRoutes(src)
	require.NoError(t, MountRESTRoutes(s, routes, guard))
	return s, testutil.WalkRoutes(t, s.Router())
}

// daemonRouteServer is a daemon REST server with no route group mounted.
func daemonRouteServer(t *testing.T) *RESTServer {
	t.Helper()
	cfg := DefaultConfig()
	cfg.RESTListenAddr = "127.0.0.1:0"
	cfg.PlatformTenantID = testPlatformTenantID
	svc, err := NewService(cfg)
	require.NoError(t, err)
	s, err := NewRESTServer(cfg, svc, slog.Default())
	require.NoError(t, err)
	return s
}

// daemonRESTRoutes sets every route group the daemon constructor, config
// delivery and BMC mount through MountRESTRoutes, each with a fake service,
// so the table holds every route those groups serve.
func daemonRESTRoutes(t *testing.T) RESTRoutes {
	t.Helper()
	return RESTRoutes{
		ConfigDelivery: routeTableConfigDelivery{},
		BMC:            routeTableBMC{},
		Core:           newRESTCoreRoutes(daemonRESTCoreSources(t)),
	}
}

// daemonRESTCoreSources are the sources the route golden mounts: every core
// group the constructor can mount, less IAM (the golden sets its own),
// zones, cluster and the tenant owner-invitation server.
func daemonRESTCoreSources(t *testing.T) restCoreSources {
	t.Helper()
	log := logging.DefaultLogger()
	return restCoreSources{
		Logger:          log,
		NTP:             NewNTPGRPCService(log, nil),
		VPN:             platformv1.UnimplementedVPNServiceServer{},
		AppServices:     restapi.AppServiceServers{},
		Compute:         &ComputeGRPCService{},
		Registry:        statusOnlyRegistry{},
		Attestation:     platformv1.UnimplementedAttestationServiceServer{},
		Reporting:       &ReportingHandles{Reports: routeTableAttestationCache{}},
		DeviceService:   routeTableDeviceService{},
		DeviceProfiles:  routeTableDeviceProfiles{},
		DeviceTemplates: routeTableDeviceTemplates{},
		DeviceAttest:    &DeviceGRPCService{},
		DNS:             platformv1.UnimplementedDNSServiceServer{},
		PXE:             platformv1.UnimplementedPXEServiceServer{},
		CA:              NewCAHolder(routeTableCA{}),
		// The daemon mounts the CA lifecycle routes on every transport, so the SDK's three lifecycle claims resolve.
		CALifecycle:   platformv1.UnimplementedCAServiceServer{},
		TPM:           platformv1.UnimplementedTPMServiceServer{},
		KMS:           &PlatformKMSBackend{},
		TenantManager: &tenant.Manager{},
		// Mounting only stores the service; the routes never call it here.
		SDN:      &SDNService{},
		Overlay:  routeTableOverlayController{},
		Gateway:  NewGatewayService(),
		VTPM:     routeTableVTPM{},
		Proxy:    &grpccreds.ProxyGRPCService{},
		Ceremony: NewCeremonyGRPCService(log, NewCeremonyService(log, nil)),
		PIV:      NewPIVGRPCService(log, NewPIVService(log, nil)),
		LUKS:     NewLUKSGRPCService(log, NewLUKSService(log, nil, RootCheckerFunc(func() bool { return true }))),
		FIDO2:    NewFIDO2GRPCService(log, NewFIDO2Service(log, nil)),
	}
}

// kmsRESTRouteCalls is one request per route the KMS REST router mounts
// (pkg/webservice/v1/rest/kms/router.go RegisterRoutes).
var kmsRESTRouteCalls = []struct{ method, path string }{
	{http.MethodPost, "/api/v1/kms/rewrap"},
	{http.MethodPost, "/api/v1/kms/keys/import"},
	{http.MethodPost, "/api/v1/kms/keys"},
	{http.MethodGet, "/api/v1/kms/keys"},
	{http.MethodGet, "/api/v1/kms/keys/k1"},
	{http.MethodDelete, "/api/v1/kms/keys/k1"},
	{http.MethodPost, "/api/v1/kms/keys/k1/rotate"},
	{http.MethodPost, "/api/v1/kms/keys/k1/revoke"},
	{http.MethodPut, "/api/v1/kms/keys/k1/status"},
	{http.MethodGet, "/api/v1/kms/keys/k1/versions"},
	{http.MethodGet, "/api/v1/kms/keys/k1/metadata"},
	{http.MethodPut, "/api/v1/kms/keys/k1/metadata"},
	{http.MethodGet, "/api/v1/kms/keys/k1/policy"},
	{http.MethodPut, "/api/v1/kms/keys/k1/policy"},
	{http.MethodGet, "/api/v1/kms/algorithms"},
	{http.MethodGet, "/api/v1/kms/backend/status"},
	{http.MethodPost, "/api/v1/kms/encrypt/k1"},
	{http.MethodPost, "/api/v1/kms/decrypt/k1"},
	{http.MethodPost, "/api/v1/kms/sign/k1"},
	{http.MethodPost, "/api/v1/kms/verify/k1"},
	{http.MethodPost, "/api/v1/kms/hmac/k1/verify"},
	{http.MethodPost, "/api/v1/kms/hmac/k1"},
	{http.MethodPost, "/api/v1/kms/hash"},
	{http.MethodPost, "/api/v1/kms/random"},
	{http.MethodPost, "/api/v1/kms/data-keys"},
	{http.MethodPost, "/api/v1/kms/data-keys/wrapped"},
	{http.MethodPost, "/api/v1/kms/deks"},
	{http.MethodGet, "/api/v1/kms/deks"},
	{http.MethodGet, "/api/v1/kms/deks/d1/status"},
	{http.MethodPost, "/api/v1/kms/deks/d1/rotate"},
	{http.MethodGet, "/api/v1/kms/deks/d1"},
	{http.MethodDelete, "/api/v1/kms/deks/d1"},
	{http.MethodPost, "/api/v1/kms/secrets"},
	{http.MethodGet, "/api/v1/kms/secrets"},
	{http.MethodGet, "/api/v1/kms/secrets/s1/versions/1"},
	{http.MethodGet, "/api/v1/kms/secrets/s1/versions"},
	{http.MethodPost, "/api/v1/kms/secrets/s1/rotate"},
	{http.MethodPost, "/api/v1/kms/secrets/s1/rollback"},
	{http.MethodPut, "/api/v1/kms/secrets/s1/status"},
	{http.MethodPut, "/api/v1/kms/secrets/s1/policy"},
	{http.MethodGet, "/api/v1/kms/secrets/s1/policy"},
	{http.MethodGet, "/api/v1/kms/secrets/s1"},
	{http.MethodDelete, "/api/v1/kms/secrets/s1"},
}

// kmsRESTAliasCalls is one request per route only the platform KMS handlers
// serve (pkg/api/rest/kms_handlers.go RegisterAliasRoutes).
var kmsRESTAliasCalls = []struct{ method, path string }{
	{http.MethodGet, "/api/v1/kms/keys/k1/export"},
	{http.MethodPost, "/api/v1/kms/encrypt"},
	{http.MethodPost, "/api/v1/kms/decrypt"},
	{http.MethodPost, "/api/v1/kms/batch-encrypt"},
	{http.MethodPost, "/api/v1/kms/batch-decrypt"},
	{http.MethodPost, "/api/v1/kms/sign"},
	{http.MethodPost, "/api/v1/kms/verify"},
	{http.MethodPost, "/api/v1/kms/hmac"},
	{http.MethodGet, "/api/v1/kms/status"},
}

// TestRESTRouteClaims_KMSRoutesNeedTheirCatalogScope pins that every KMS
// REST route runs behind the catalog scope guard: no credential answers
// 401, a credential without the route's scope answers 403.
func TestRESTRouteClaims_KMSRoutesNeedTheirCatalogScope(t *testing.T) {
	guard := restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"ca:read"}}, nil, nil)
	s, _ := daemonRouteTableWithKMS(t, guard, nil)
	for _, c := range slices.Concat(kmsRESTRouteCalls, kmsRESTAliasCalls) {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, httptest.NewRequest(c.method, c.path, strings.NewReader("{}")))
			require.Equal(t, http.StatusUnauthorized, w.Code, "no credential: body %s", w.Body.String())

			w = httptest.NewRecorder()
			r := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer t")
			s.Router().ServeHTTP(w, r)
			require.Equal(t, http.StatusForbidden, w.Code, "credential without the scope: body %s", w.Body.String())
		})
	}
}

// daemonDivergentClaims are SDK claims under a prefix both REST servers serve
// that reach no daemon route of their own shape. All but GetBootConfig
// resolve on the webservice router, where route_coverage_test.go checks them. One SDK route table addresses both
// servers, so repointing a claim at the daemon's shape would break it on the
// webservice: which server answers the operation, or the daemon gaining the
// webservice's route, is a capability decision (#452). Keyed by gRPC method.
// TestDaemonDivergentClaims_StillDiverge makes the map shrink-only.
var daemonDivergentClaims = map[string]string{
	"/platform.v1.CAService/RevokeCertificate": "#452: the daemon revokes at POST /api/v1/ca/certificates/{serial}/revoke; the claim is the webservice's DELETE shape",

	"/platform.v1.AttestationService/CollectHostAttestation": attestationQuoteOnWebservice,
	"/platform.v1.AttestationService/GetAttestationQuote":    attestationQuoteOnWebservice,
	"/platform.v1.AttestationService/PollDeviceVerdicts":     "#452 (#997 s3): the daemon mounts no verdicts router; the webservice serves GET /api/v1/attestation/verdicts",

	"/platform.v1.DeviceService/BootCertificate": deviceMachineFacingOnWebservice,
	"/platform.v1.DeviceService/BootDelivery":    deviceMachineFacingOnWebservice,

	"/platform.v1.PXEService/WebhookComplete": pxeWebhookOnWebservice,

	"/platform.v1.IDevIDService/ActivateCredential":       idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/CreateIAKCSR":             idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/CreateIDevIDCSR":          idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/DeleteIAKCertificate":     idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/DeleteIDevIDCertificate":  idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/FlushTransientContexts":   idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GenerateIAK":              idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GenerateIDevID":           idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GetDeviceAttributes":      idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GetIAKCertificate":        idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GetIAKInfo":               idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GetIDevIDCertificate":     idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/GetIDevIDInfo":            idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/HasIAK":                   idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/HasIDevID":                idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/InstallIAKCertificate":    idevidOnTPMPrefix,
	"/platform.v1.IDevIDService/InstallIDevIDCertificate": idevidOnTPMPrefix,

	"/platform.v1.ProvisioningGateway/GetBootConfig":         "#452: no server serves it; platformd holds no per-MAC boot configuration (route_coverage_test.go unroutedClaims)",
	"/platform.v1.ProvisioningGateway/NotifyInstallComplete": pxeGatewayOnWebservice,
	"/platform.v1.ProvisioningGateway/RegisterPXEDevice":     pxeGatewayOnWebservice,
	"/platform.v1.ProvisioningGateway/ReportDeviceState":     pxeGatewayOnWebservice,

	"/platform.v1.RegistryService/Inspect": registryImagesOnWebservice,

	"/platform.v1.TenantService/CheckQuota":             "#452 (claim from #304): the daemon checks at POST /api/v1/tenants/{id}/check-quota with its own JSON; the claim is the webservice's /quota-check (sdk_rest_roundtrip_test.go)",
	"/platform.v1.TenantService/GetTenantBarrierStatus": "#452: the daemon serves GET /api/v1/tenants/{id}/barrier/status (docs/tenant/api.md); the claim is the webservice's /barrier",

	"/platform.v1.RegistryService/Delete": "#452: the daemon serves DELETE /api/v1/compute/images/{repository:.+} (rest/registry/router.go's route), one path var holding repository[:tag]; the claim's {repository}:{reference} segment has no route of its shape",

	"/platform.v1.VTPMService/ReadVTPMPCR":   "#452: the daemon reads one PCR at GET /api/v1/vtpm/bundles/{id}/pcr/{index}; the claim is the webservice's /pcrs",
	"/platform.v1.VTPMService/ExtendVTPMPCR": "#452: the daemon's vTPM routes have no PCR extend",
}

const (
	idevidOnTPMPrefix      = "#452: the daemon serves IDevID and IAK under /api/v1/tpm/idevid and /api/v1/tpm/iak (rest_idevid.go, registerIDevIDRoutes); the claim is the webservice's /api/v1/idevid shape"
	pxeGatewayOnWebservice = "#452: the per-MAC PXE gateway routes are the webservice's (rest/pxe/gateway.go); the daemon mounts none"
	// registryImagesOnWebservice: the registry Inspect read is served by the
	// webservice under /api/v1/compute/images (rest/registry, #1970); the
	// daemon now serves List and Status itself.
	registryImagesOnWebservice = "#452 (#1970): the registry Inspect route under /api/v1/compute/images is the webservice's (rest/registry); the daemon does not mount it"
	// attestationQuoteOnWebservice and deviceMachineFacingOnWebservice are the
	// caller-gated quote routes and the machine-facing device routes, which
	// the daemon does not mount (#997 s3).
	attestationQuoteOnWebservice    = "#452 (#997 s3): the quote and host collection routes take the caller-admission gate (RegisterQuoteRoutes), which the daemon does not mount"
	deviceMachineFacingOnWebservice = "#452 (#997 s3): the machine-facing device routes (RegisterMachineFacingRoutes) are the webservice's; the daemon mounts none"
	pxeWebhookOnWebservice          = "#452 (#997 s4): the credential-less install webhook (RegisterMachineFacingRoutes, #238) is the webservice route; the daemon mounts none"
)

// landsOnClaimedShape routes the claim through the daemon's table. It returns
// the template the request reached, and whether that template has the claim's
// shape: a claim that resolves to a sibling route is answered by a different
// operation, which is no better than a 404 (#321).
func landsOnClaimedShape(s *RESTServer, built []string, c sdkrest.RouteClaim) (string, bool) {
	route, ok := testutil.MatchClaim(s.Router(), c.Method, c.Path, built)
	if !ok {
		return "", false
	}
	template, err := route.GetPathTemplate()
	if err != nil {
		return "", false
	}
	return template, testutil.NormalisePlaceholders(template) == testutil.NormalisePlaceholders(c.Path)
}

// servedPrefixes counts the daemon's built /api/v1 routes by first segment.
func servedPrefixes(built []string) map[string]int {
	served := map[string]int{}
	for _, route := range built {
		_, path, _ := strings.Cut(route, " ")
		if strings.HasPrefix(path, "/api/v1/") {
			served[testutil.ClaimPrefix(path)]++
		}
	}
	return served
}

// TestDaemonRESTRouteClaims_ResolveAgainstBuiltRoutes is the daemon half of
// route_coverage_test.go: every SDK claim under a prefix this server serves
// must route to a template of the claim's own shape, or be recorded in
// daemonDivergentClaims. As there, the check runs one way; the daemon may
// serve more than any SDK method calls.
func TestDaemonRESTRouteClaims_ResolveAgainstBuiltRoutes(t *testing.T) {
	s, built := daemonRouteTable(t, restapi.NewScopeGuard(nil, nil, nil))
	served := servedPrefixes(built)
	require.NotEmpty(t, served, "the fixture built no /api/v1 routes; this test would pass vacuously")

	claims := sdkrest.RouteClaims()
	sort.Slice(claims, func(i, j int) bool { return claims[i].GRPCMethod < claims[j].GRPCMethod })

	checked := map[string]int{}
	var broken []string
	for _, c := range claims {
		prefix := testutil.ClaimPrefix(c.Path)
		if served[prefix] == 0 {
			continue
		}
		checked[prefix]++
		if _, ok := daemonDivergentClaims[c.GRPCMethod]; ok {
			continue
		}
		template, ok := landsOnClaimedShape(s, built, c)
		if ok {
			continue
		}
		if template == "" {
			template = "no route"
		}
		broken = append(broken, c.GRPCMethod+"\n      claims:  "+c.Method+" "+c.Path+"\n      matched: "+template)
	}

	prefixes := make([]string, 0, len(checked))
	total := 0
	for prefix, n := range checked {
		prefixes = append(prefixes, prefix)
		total += n
	}
	sort.Strings(prefixes)
	for _, prefix := range prefixes {
		t.Logf("%-14s %3d claim(s) checked against %3d daemon route(s)", prefix, checked[prefix], served[prefix])
	}
	t.Logf("%d claims checked, %d recorded in daemonDivergentClaims", total, len(daemonDivergentClaims))
	require.GreaterOrEqual(t, total, 200,
		"only %d claims fell under a daemon prefix; the fixture almost certainly failed to wire a setter", total)

	require.Emptyf(t, broken,
		"%d SDK route claim(s) do not reach a daemon route of their own shape:\n\n    %s\n\n"+
			"Fix the claim in sdk/go/transport/rest/adapter.go when the daemon's route is the "+
			"contract, or, when the webservice serves the claim and the choice of server is "+
			"open, record it in daemonDivergentClaims with the issue that tracks it.",
		len(broken), strings.Join(broken, "\n\n    "))
}

// TestDaemonOnlyPrefixes_DaemonServesEach keeps testutil.DaemonOnlyPrefixes
// honest on this side. The webservice walk skips claims under each entry, so
// an entry this server builds nothing under would leave those claims checked
// by neither test.
func TestDaemonOnlyPrefixes_DaemonServesEach(t *testing.T) {
	_, built := daemonRouteTable(t, restapi.NewScopeGuard(nil, nil, nil))

	routes := map[string]int{}
	for _, route := range built {
		_, path, _ := strings.Cut(route, " ")
		if prefix, ok := testutil.DaemonOnlyPrefixOf(path); ok {
			routes[prefix]++
		}
	}

	var empty []string
	for prefix := range testutil.DaemonOnlyPrefixes {
		if routes[prefix] == 0 {
			empty = append(empty, prefix)
		}
	}
	sort.Strings(empty)
	require.Emptyf(t, empty,
		"the daemon REST server builds no route under %v; remove the entries from "+
			"testutil.DaemonOnlyPrefixes so the webservice walk checks their claims", empty)
}

// TestDaemonDivergentClaims_StillDiverge makes daemonDivergentClaims a
// ratchet: an entry whose claim now lands on its own shape, which is no
// longer a claim, or whose prefix the daemon no longer serves must be deleted.
func TestDaemonDivergentClaims_StillDiverge(t *testing.T) {
	s, built := daemonRouteTable(t, restapi.NewScopeGuard(nil, nil, nil))
	served := servedPrefixes(built)

	live := map[string]sdkrest.RouteClaim{}
	for _, c := range sdkrest.RouteClaims() {
		live[c.GRPCMethod] = c
	}

	var stale []string
	for method, reason := range daemonDivergentClaims {
		require.Containsf(t, reason, "#452", "%s: every entry names the issue that tracks it", method)
		c, ok := live[method]
		switch {
		case !ok:
			stale = append(stale, method+" (no longer a claim)")
		case served[testutil.ClaimPrefix(c.Path)] == 0:
			stale = append(stale, method+" (the daemon no longer serves "+testutil.ClaimPrefix(c.Path)+")")
		default:
			if _, lands := landsOnClaimedShape(s, built, c); lands {
				stale = append(stale, method+" (now lands on "+c.Method+" "+c.Path+")")
			}
		}
	}

	sort.Strings(stale)
	require.Emptyf(t, stale,
		"%d daemonDivergentClaims entr(ies) no longer describe a divergence:\n  %s\n\nDelete them.",
		len(stale), strings.Join(stale, "\n  "))
}
