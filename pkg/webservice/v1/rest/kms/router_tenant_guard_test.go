package kms

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/routereport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// stubDEK is a non-nil DEK client whose methods are never called.
type stubDEK struct{ dekclient.Client }

// TestKMSRouter_NoGuardOfItsOwn: the router applies no session guard, so a
// caller that mounts it as NewKMSRouter + RegisterRoutes reaches the
// handlers (#2849 Codex P1: a router-level guard made every such caller
// answer 403). The guard belongs where the webservice mounts the router.
func TestKMSRouter_NoGuardOfItsOwn(t *testing.T) {
	logger := logging.DefaultLogger()
	parent := mux.NewRouter()
	NewKMSRouter(logger, nil, nil, nil, nil, response.NewResponseWriter(logger, nil)).RegisterRoutes(parent)
	for _, probe := range []struct{ method, path string }{
		{http.MethodPost, "/kms/random"},
		{http.MethodGet, "/kms/keys"},
		{http.MethodPost, "/kms/batch-encrypt"},
		{http.MethodPost, "/kms/batch-decrypt"},
	} {
		w := httptest.NewRecorder()
		parent.ServeHTTP(w, httptest.NewRequest(probe.method, probe.path, strings.NewReader(`{"num_bytes":4}`)))
		// Every client is nil, so the handler answers 503: it ran.
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s: status = %d, want 503 from the handler", probe.method, probe.path, w.Code)
		}
	}
}

// reportedUnavailable mounts kr and collects the routes it reports
// unavailable during registration, keyed "METHOD template".
func reportedUnavailable(t *testing.T, kr *KMSRouter) map[string]string {
	t.Helper()
	got := map[string]string{}
	routereport.Mount(mux.NewRouter(), func(service string, route *mux.Route) {
		template, err := route.GetPathTemplate()
		if err != nil {
			t.Fatalf("path template: %v", err)
		}
		methods, _ := route.GetMethods()
		got[strings.Join(methods, ",")+" "+template] = service
	}, kr.RegisterRoutes)
	return got
}

// TestKMSRouter_RegisterRoutesIsTheOnlyRegistration: RegisterRoutes is the
// router's one public registration method, and no exported method takes
// *mux.Route values in a parameter or a callback (#2849 Codex P1:
// RegisterRoutesReporting handed external callers the live routes). The
// webservice's capability reporting goes through internal/routereport.
func TestKMSRouter_RegisterRoutesIsTheOnlyRegistration(t *testing.T) {
	routeType := reflect.TypeOf((*mux.Route)(nil))
	var mentions func(reflect.Type) bool
	mentions = func(tp reflect.Type) bool {
		switch {
		case tp == routeType:
			return true
		case tp.Kind() == reflect.Func:
			for i := 0; i < tp.NumIn(); i++ {
				if mentions(tp.In(i)) {
					return true
				}
			}
			for i := 0; i < tp.NumOut(); i++ {
				if mentions(tp.Out(i)) {
					return true
				}
			}
		case tp.Kind() == reflect.Slice || tp.Kind() == reflect.Map:
			return mentions(tp.Elem())
		}
		return false
	}
	rt := reflect.TypeOf(&KMSRouter{})
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		if strings.HasPrefix(m.Name, "RegisterRoutes") && m.Name != "RegisterRoutes" {
			t.Errorf("KMSRouter.%s: a second public registration method", m.Name)
		}
		for in := 1; in < m.Type.NumIn(); in++ {
			if mentions(m.Type.In(in)) {
				t.Errorf("KMSRouter.%s takes %s: mounted routes reach an external caller", m.Name, m.Type.In(in))
			}
		}
	}
}

// TestKMSRouter_PlainRegisterRoutesReportsNothing: a caller mounting the
// router itself gets no report and no leftover binding on its router.
func TestKMSRouter_PlainRegisterRoutesReportsNothing(t *testing.T) {
	logger := logging.DefaultLogger()
	parent := mux.NewRouter()
	NewKMSRouter(logger, nil, nil, nil, nil, response.NewResponseWriter(logger, nil)).RegisterRoutes(parent)
	if routereport.For(parent) != nil {
		t.Fatal("a plain RegisterRoutes left a report callback bound")
	}
	if n := len(reportedUnavailable(t, NewKMSRouter(logger, nil, nil, nil, nil,
		response.NewResponseWriter(logger, nil)))); n == 0 {
		t.Fatal("the webservice mount reported no unavailable route with every client nil")
	}
}

// TestKMSRouter_ExposesNoMountedRoutes: the router reports unavailable
// routes only while it mounts them; no exported method hands out the live
// *mux.Route values afterwards (#2849 Codex P1: UnconfiguredRoutes let any
// holder of the router change route matchers and handlers).
func TestKMSRouter_ExposesNoMountedRoutes(t *testing.T) {
	routeType := reflect.TypeOf((*mux.Route)(nil))
	rt := reflect.TypeOf(&KMSRouter{})
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		for o := 0; o < m.Type.NumOut(); o++ {
			out := m.Type.Out(o)
			if out == routeType || (out.Kind() == reflect.Map && out.Key() == routeType) ||
				((out.Kind() == reflect.Slice || out.Kind() == reflect.Map) && out.Elem() == routeType) {
				t.Errorf("KMSRouter.%s returns %s: mounted routes leak out of registration", m.Name, out)
			}
		}
	}
}

// TestKMSRouter_UnconfiguredRoutesPerClient: a router with only the
// key-management client reports every crypto, data-key, DEK and secrets
// route as unavailable under its client's name, and no key route (#2849
// Codex P1: the capability listing enabled Hash, Random and the data-key
// operations, which then answered 503).
func TestKMSRouter_UnconfiguredRoutesPerClient(t *testing.T) {
	logger := logging.DefaultLogger()
	got := reportedUnavailable(t, NewKMSRouter(logger, &fakeKMSClient{}, nil, nil, nil, response.NewResponseWriter(logger, nil)))
	for op, service := range map[string]string{
		"POST /kms/hash":                  serviceCrypto,
		"POST /kms/random":                serviceCrypto,
		"POST /kms/hmac/{name}":           serviceCrypto,
		"POST /kms/data-keys":             serviceCrypto,
		"POST /kms/data-keys/wrapped":     serviceCrypto,
		"POST /kms/encrypt/{name}":        serviceCrypto,
		"POST /kms/rewrap":                serviceCrypto,
		"POST /kms/batch-encrypt":         serviceCrypto,
		"POST /kms/batch-decrypt":         serviceCrypto,
		"GET /kms/deks":                   serviceDEK,
		"GET /kms/secrets/{name}":         serviceSecrets,
		"POST /kms/secrets/{name}/rotate": serviceSecrets,
	} {
		if got[op] != service {
			t.Errorf("%s: unconfigured service = %q, want %q", op, got[op], service)
		}
	}
	var keyRoutes []string
	for op := range got {
		if strings.Contains(op, "/kms/keys") || strings.HasSuffix(op, "/kms/backend/status") ||
			strings.HasSuffix(op, "/kms/algorithms") {
			keyRoutes = append(keyRoutes, op)
		}
	}
	sort.Strings(keyRoutes)
	if len(keyRoutes) != 0 {
		t.Fatalf("key-management routes reported unconfigured with the client set: %v", keyRoutes)
	}

	// With every client set, no route is unconfigured.
	full := NewKMSRouter(logger, &fakeKMSClient{}, &fakeCryptoClient{}, stubDEK{}, &fakeSecretsClient{},
		response.NewResponseWriter(logger, nil))
	if n := len(reportedUnavailable(t, full)); n != 0 {
		t.Fatalf("all clients set: %d unconfigured routes, want 0", n)
	}
}
