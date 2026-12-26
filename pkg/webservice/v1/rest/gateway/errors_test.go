package gateway

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestGatewayRouterErrors_Unexported keeps the 400 error types of the load
// balancer and perf routes out of the package's exported API: only the
// answer body is the contract.
func TestGatewayRouterErrors_Unexported(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts := spec.(*ast.TypeSpec)
				switch ts.Name.Name {
				case "ErrInvalidPort", "ErrInvalidZone":
					t.Errorf("%s exports %s", name, ts.Name.Name)
				}
			}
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
