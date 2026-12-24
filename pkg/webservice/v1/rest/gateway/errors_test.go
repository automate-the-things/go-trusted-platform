package gateway

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The names of the 400 error types are part of the package's exported API.
var (
	_ error = (*ErrInvalidPort)(nil)
	_ error = (*ErrInvalidZone)(nil)
)

// TestGatewayRouters_ExportedMethods pins the routers' exported assembly
// API: the system tenant guard and the route registration. Scope checks are
// composed into the guard, not set through a method of their own.
func TestGatewayRouters_ExportedMethods(t *testing.T) {
	want := []string{"RegisterRoutes", "SetSystemTenantGuard"}
	for _, r := range []any{&LBRouter{}, &NAT64Router{}, &PerfRouter{}} {
		typ := reflect.TypeOf(r)
		var got []string
		for i := range typ.NumMethod() {
			got = append(got, typ.Method(i).Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s exports %v, want %v", typ, got, want)
		}
	}
}

// TestGatewayRouterErrors_Bodies pins the 400 bodies the port and zone
// checks answer.
func TestGatewayRouterErrors_Bodies(t *testing.T) {
	cases := []struct {
		name, method, path string
		body               any
		want               string
	}{
		{"path port", http.MethodGet, "/sdn/gateway/lb/vips/tcp/198.51.100.5/0", nil, "port must be 1-65535"},
		{"vip port", http.MethodPost, "/sdn/gateway/lb/vips",
			map[string]any{"address": "198.51.100.5", "port": 0, "protocol": "tcp"}, "port must be 1-65535"},
		{"backend port", http.MethodPut, "/sdn/gateway/lb/vips/tcp/198.51.100.5/443/backends",
			map[string]any{"backends": []map[string]any{{"address": "198.51.100.10", "port": 0}}}, "backend port must be 1-65535"},
		{"zone", http.MethodGet, "/sdn/gateway/perf/conntrack?zone=abc", nil, `zone must be 0-65535, got \"abc\"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &mockLBGatewayService{}
			rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("body = %s, want it to carry %q", rec.Body.String(), tc.want)
			}
		})
	}
}
