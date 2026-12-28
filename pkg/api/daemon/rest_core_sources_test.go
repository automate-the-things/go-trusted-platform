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
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type (
	coreSourceAuthFactorPEP   struct{ restapi.AuthFactorPEP }
	coreSourceAuthFactorUsers struct{ restapi.AuthFactorUsers }
	coreSourceZones           struct{ gateway.ZoneService }
	coreSourceOrchestrator    struct{ compute.Orchestrator }
)

// fullRESTCoreSources sets every source: the golden's, plus the ones the
// golden leaves out.
func fullRESTCoreSources(t *testing.T) restCoreSources {
	t.Helper()
	src := goldenRESTCoreSources(t)
	src.AppServices = restapi.AppServiceServers{
		Cache:         platformv1.UnimplementedCacheServiceServer{},
		Scheduler:     platformv1.UnimplementedSchedulerServiceServer{},
		Messaging:     platformv1.UnimplementedMessagingServiceServer{},
		ObjectStorage: platformv1.UnimplementedObjectStorageServiceServer{},
	}
	src.AuthFactorPEP = coreSourceAuthFactorPEP{}
	src.AuthFactorUsers = coreSourceAuthFactorUsers{}
	src.IAMTokens = &IAMTokenService{}
	src.Zones = coreSourceZones{}
	src.Cluster = platformv1.UnimplementedClusterServiceServer{}
	src.TenantServer = NewTenantGRPCServer()
	return src
}

// isUnset reports whether a RESTCoreRoutes field carries nothing: a true nil
// interface or pointer, an empty slice, or a zero struct.
func isUnset(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	case reflect.Slice:
		return v.Len() == 0
	default:
		return v.IsZero()
	}
}

func TestNewRESTCoreRoutes_EverySourceMounts(t *testing.T) {
	// Fields no source sets, each with the reason.
	unsetByDesign := map[string]string{}

	core := newRESTCoreRoutes(fullRESTCoreSources(t))
	v := reflect.ValueOf(*core)
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		if _, ok := unsetByDesign[name]; ok {
			continue
		}
		assert.False(t, isUnset(v.Field(i)), "RESTCoreRoutes.%s is unset with every source set", name)
	}
}

func TestNewRESTCoreRoutes_NilSourceSkipsGroup(t *testing.T) {
	tests := []struct {
		group  string
		clear  func(*restCoreSources)
		fields []string
	}{
		{"NTP", func(s *restCoreSources) { s.NTP = nil }, []string{"NTP"}},
		{"Compute", func(s *restCoreSources) { s.Compute = nil }, []string{"Compute"}},
		{"Reporting", func(s *restCoreSources) { s.Reporting = nil }, []string{"Reporting"}},
		{"DeviceAttest", func(s *restCoreSources) { s.DeviceAttest = nil }, []string{"DeviceAttest"}},
		{"AuthFactorPEP", func(s *restCoreSources) { s.AuthFactorPEP = nil }, []string{"AuthFactorPEP"}},
		{"AuthFactorUsers", func(s *restCoreSources) { s.AuthFactorUsers = nil }, []string{"AuthFactorUsers"}},
		{"KMS", func(s *restCoreSources) { s.KMS = nil }, []string{"KMS", "KMSClients"}},
		{"IAM", func(s *restCoreSources) { s.IAM = nil }, []string{"IAM", "IAMPEP", "IAMTokens"}},
		{"IAMPEP", func(s *restCoreSources) { s.IAMPEP = nil }, []string{"IAMPEP"}},
		{"TenantManager", func(s *restCoreSources) { s.TenantManager = nil }, []string{"TenantManager", "TenantOptions"}},
		{"TenantServer", func(s *restCoreSources) { s.TenantServer = nil }, []string{"TenantOptions"}},
		{"Overlay", func(s *restCoreSources) { s.Overlay = nil }, []string{"Overlay"}},
		{"Proxy", func(s *restCoreSources) { s.Proxy = nil }, []string{"Proxy"}},
		{"Ceremony", func(s *restCoreSources) { s.Ceremony = nil }, []string{"Ceremony"}},
		{"PIV", func(s *restCoreSources) { s.PIV = nil }, []string{"PIV"}},
		{"LUKS", func(s *restCoreSources) { s.LUKS = nil }, []string{"LUKS"}},
		{"FIDO2", func(s *restCoreSources) { s.FIDO2 = nil }, []string{"FIDO2"}},
	}
	for _, tt := range tests {
		t.Run(tt.group, func(t *testing.T) {
			src := fullRESTCoreSources(t)
			tt.clear(&src)
			v := reflect.ValueOf(*newRESTCoreRoutes(src))
			cleared := map[string]bool{}
			for _, name := range tt.fields {
				cleared[name] = true
				f := v.FieldByName(name)
				require.True(t, f.IsValid(), "RESTCoreRoutes has no field %s", name)
				assert.True(t, isUnset(f), "a nil %s source left RESTCoreRoutes.%s set", tt.group, name)
			}
			for i := range v.NumField() {
				name := v.Type().Field(i).Name
				if !cleared[name] {
					assert.False(t, isUnset(v.Field(i)), "a nil %s source cleared RESTCoreRoutes.%s", tt.group, name)
				}
			}
		})
	}
}

// TestNew_SetsEveryRESTCoreSource keeps New passing every source: a source
// the constructor stops setting would silently skip its group.
func TestNew_SetsEveryRESTCoreSource(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "daemon.go", nil, 0)
	require.NoError(t, err)

	var lits []*ast.CompositeLit
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			if id, ok := lit.Type.(*ast.Ident); ok && id.Name == "restCoreSources" {
				lits = append(lits, lit)
			}
		}
		return true
	})
	require.Len(t, lits, 1, "daemon.go must build exactly one restCoreSources literal")

	keys := map[string]bool{}
	for _, elt := range lits[0].Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		require.True(t, ok, "the restCoreSources literal in New must be keyed")
		id, ok := kv.Key.(*ast.Ident)
		require.True(t, ok)
		keys[id.Name] = true
	}
	typ := reflect.TypeOf(restCoreSources{})
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		assert.True(t, keys[name], "New does not set restCoreSources.%s", name)
	}
}

// TestNew_MountsRESTCoreGroups builds a daemon with REST on and walks the
// routes its REST server serves: a group whose service New creates, or takes
// from the config, must be mounted. The parser test above sees a source New
// stops setting; this one also sees a gated source New sets to nil.
func TestNew_MountsRESTCoreGroups(t *testing.T) {
	// One route of each group, by the source that gates it. The route is
	// gone when New passes that source as nil.
	routes := map[string]string{
		"VPN":             "GET /api/v1/vpn/status",
		"Registry":        "GET /api/v1/compute/images/status",
		"Attestation":     "GET /api/v1/attestation/reports",
		"DeviceService":   "GET /api/v1/platform/devices/count",
		"DeviceProfiles":  "GET /api/v1/device/profiles",
		"DeviceTemplates": "GET /api/v1/device/templates",
		"DeviceAttest":    "POST /api/v1/platform/devices/{id}/attest",
		"DNS":             "GET /api/v1/dns/zones",
		"PXE":             "GET /api/v1/pxe/status",
		"CA":              "GET /api/v1/ca/bundle",
		"CALifecycle":     "POST /api/v1/ca/init",
		"TPM":             "GET /api/v1/tpm/info",
		"Gateway":         "GET /api/v1/sdn/gateway/status",
		"VTPM":            "GET /api/v1/vtpm/bundles",
		"NTP":             "GET /api/v1/ntp/status",
		"Compute":         "GET /api/v1/compute/vms",
		"TenantManager":   "GET /api/v1/tenants",
		"Proxy":           "GET /api/v1/proxy/status",
		"Ceremony":        "GET /api/v1/ceremony/status",
		"PIV":             "GET /api/v1/piv/devices",
		"LUKS":            "GET /api/v1/luks/info",
		"FIDO2":           "GET /api/v1/fido2/devices",
	}
	// Groups MountRESTRoutes mounts with or without their source: the walk
	// shows New mounts them, not that the source is set. A nil SDN source
	// leaves its routes to SetZoneService, which mounts them without the
	// scope guard: the zone request below sees that.
	ungated := map[string]string{
		"AppServices":  "GET /api/v1/cache/stats",
		"SDN":          "GET /api/v1/sdn/bridges",
		"Zones":        "GET /api/v1/sdn/zones",
		"Cluster":      "GET /api/v1/cluster/status",
		"TenantServer": "POST /api/v1/tenants/{id}/initial-admin-invitation",
	}
	// Sources this test does not check, each with the reason.
	leftOut := map[string]string{
		"Logger":          "not a route group",
		"AuthFactorPEP":   "sets the auth factor handlers' policy check and mounts no route",
		"AuthFactorUsers": "gates no route; TestNew_MountsIdentityKMSAndOverlayGroups checks it is set",
		"KMSDEKs":         "gates no route; a nil one answers the DEK routes 503",
		"KMSSecrets":      "gates no route; a nil one answers the secret routes 503",
		"Reporting":       "its routes mount with Attestation, whatever Reporting is",
		"Overlay":         "checked by TestNew_MountsIdentityKMSAndOverlayGroups",
		"KMS":             "checked by TestNew_MountsIdentityKMSAndOverlayGroups",
		"IAM":             "checked by TestNew_MountsIdentityKMSAndOverlayGroups",
		"IAMPEP":          "a nil one makes New fail when IAM is set, which TestNew_MountsIdentityKMSAndOverlayGroups would see",
		"IAMTokens":       "gates no route; TestNew_MountsIdentityKMSAndOverlayGroups checks the instance",
	}
	typ := reflect.TypeOf(restCoreSources{})
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		listed := 0
		for _, m := range []map[string]string{routes, ungated, leftOut} {
			if _, ok := m[name]; ok {
				listed++
			}
		}
		assert.Equal(t, 1, listed, "restCoreSources.%s needs one route or one reason", name)
	}

	config := testConfig(filepath.Join(t.TempDir(), "daemon.sock"))
	config.EnableREST = true
	config.ComputeOrchestrator = coreSourceOrchestrator{}
	config.RegistryService = statusOnlyRegistry{}
	config.DeviceService = routeTableDeviceService{}
	config.DeviceProfileService = routeTableDeviceProfiles{}
	config.DeviceTemplateService = routeTableDeviceTemplates{}
	config.VTPMService = routeTableVTPM{}
	config.PlatformTenantManager = &tenant.Manager{}
	config.PlatformTenantID = iamRESTSystemTenant

	d, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() {
		// The daemon was never started, which Stop reports.
		if err := d.Stop(context.Background()); err != nil {
			assert.ErrorIs(t, err, ErrDaemonNotRunning{})
		}
	})
	require.NotNil(t, d.concreteRestServer, "New built no REST server")

	served := testutil.WalkServingRoutes(t, d.concreteRestServer.Router())
	for _, m := range []map[string]string{routes, ungated} {
		for source, route := range m {
			assert.Contains(t, served, route, "New does not mount the %s group", source)
		}
	}

	recorder := httptest.NewRecorder()
	d.concreteRestServer.Router().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/sdn/zones", nil))
	assert.Equal(t, http.StatusUnauthorized, recorder.Code,
		"New serves the SDN routes without the scope guard: %s", recorder.Body.String())
}
