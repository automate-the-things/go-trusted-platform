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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// proxyServer records each proxy call (the rpc name and its request) and
// answers with the response configured for that rpc, or with err when it is
// set.
type proxyServer struct {
	platformv1.UnimplementedProxyServiceServer
	err       error
	responses map[string]proto.Message

	calls []string
	reqs  []proto.Message
}

// answer records the call and returns the configured response as T.
func proxyAnswer[T proto.Message](s *proxyServer, rpc string, req proto.Message) (T, error) {
	var zero T
	s.calls = append(s.calls, rpc)
	s.reqs = append(s.reqs, req)
	if s.err != nil {
		return zero, s.err
	}
	resp, _ := s.responses[rpc].(T)
	return resp, nil
}

func (s *proxyServer) CreateRoute(_ context.Context, req *platformv1.CreateProxyRouteRequest) (*platformv1.CreateProxyRouteResponse, error) {
	return proxyAnswer[*platformv1.CreateProxyRouteResponse](s, "CreateRoute", req)
}

func (s *proxyServer) GetRoute(_ context.Context, req *platformv1.GetProxyRouteRequest) (*platformv1.GetProxyRouteResponse, error) {
	return proxyAnswer[*platformv1.GetProxyRouteResponse](s, "GetRoute", req)
}

func (s *proxyServer) UpdateRoute(_ context.Context, req *platformv1.UpdateProxyRouteRequest) (*platformv1.UpdateProxyRouteResponse, error) {
	return proxyAnswer[*platformv1.UpdateProxyRouteResponse](s, "UpdateRoute", req)
}

func (s *proxyServer) DeleteRoute(_ context.Context, req *platformv1.DeleteProxyRouteRequest) (*platformv1.DeleteProxyRouteResponse, error) {
	return proxyAnswer[*platformv1.DeleteProxyRouteResponse](s, "DeleteRoute", req)
}

func (s *proxyServer) ListRoutes(_ context.Context, req *platformv1.ListProxyRoutesRequest) (*platformv1.ListProxyRoutesResponse, error) {
	return proxyAnswer[*platformv1.ListProxyRoutesResponse](s, "ListRoutes", req)
}

func (s *proxyServer) CreatePool(_ context.Context, req *platformv1.CreateProxyPoolRequest) (*platformv1.CreateProxyPoolResponse, error) {
	return proxyAnswer[*platformv1.CreateProxyPoolResponse](s, "CreatePool", req)
}

func (s *proxyServer) GetPool(_ context.Context, req *platformv1.GetProxyPoolRequest) (*platformv1.GetProxyPoolResponse, error) {
	return proxyAnswer[*platformv1.GetProxyPoolResponse](s, "GetPool", req)
}

func (s *proxyServer) UpdatePool(_ context.Context, req *platformv1.UpdateProxyPoolRequest) (*platformv1.UpdateProxyPoolResponse, error) {
	return proxyAnswer[*platformv1.UpdateProxyPoolResponse](s, "UpdatePool", req)
}

func (s *proxyServer) DeletePool(_ context.Context, req *platformv1.DeleteProxyPoolRequest) (*platformv1.DeleteProxyPoolResponse, error) {
	return proxyAnswer[*platformv1.DeleteProxyPoolResponse](s, "DeletePool", req)
}

func (s *proxyServer) ListPools(_ context.Context, req *platformv1.ListProxyPoolsRequest) (*platformv1.ListProxyPoolsResponse, error) {
	return proxyAnswer[*platformv1.ListProxyPoolsResponse](s, "ListPools", req)
}

func (s *proxyServer) GetProxyConfig(_ context.Context, req *platformv1.GetProxyConfigRequest) (*platformv1.GetProxyConfigResponse, error) {
	return proxyAnswer[*platformv1.GetProxyConfigResponse](s, "GetProxyConfig", req)
}

func (s *proxyServer) GetProxyStatus(_ context.Context, req *platformv1.GetProxyStatusRequest) (*platformv1.GetProxyStatusResponse, error) {
	return proxyAnswer[*platformv1.GetProxyStatusResponse](s, "GetProxyStatus", req)
}

func (s *proxyServer) ReloadProxyConfig(_ context.Context, req *platformv1.ReloadProxyConfigRequest) (*platformv1.ReloadProxyConfigResponse, error) {
	return proxyAnswer[*platformv1.ReloadProxyConfigResponse](s, "ReloadProxyConfig", req)
}

func (s *proxyServer) GetZoneMatrix(_ context.Context, req *platformv1.GetProxyZoneMatrixRequest) (*platformv1.GetProxyZoneMatrixResponse, error) {
	return proxyAnswer[*platformv1.GetProxyZoneMatrixResponse](s, "GetZoneMatrix", req)
}

// proxyBindingOver returns a ProxyBinding whose client reaches server
// through the SDK's embedded transport.
func proxyBindingOver(t *testing.T, server platformv1.ProxyServiceServer) *ProxyBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{
			Daemon: platformv1.UnimplementedPlatformDaemonServer{},
			Proxy:  server,
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewProxyBinding(logger, conn)
}

func testProxyRoute() *platformv1.ProxyRoute {
	return &platformv1.ProxyRoute{
		Id:          "api",
		Hosts:       []string{"api.example.test"},
		PathPrefix:  "/v1",
		PoolId:      "backend",
		StripPrefix: true,
	}
}

func testProxyPool() *platformv1.ProxyPool {
	return &platformv1.ProxyPool{
		Id:                  "backend",
		Backends:            []*platformv1.ProxyBackend{{Url: "http://192.0.2.10:8080", Weight: 3}},
		Balancer:            "round_robin",
		MaxIdleConnsPerHost: 8,
	}
}

func testProxyRouteBody() map[string]interface{} {
	return map[string]interface{}{
		"id":          "api",
		"hosts":       []interface{}{"api.example.test"},
		"pathPrefix":  "/v1",
		"poolId":      "backend",
		"stripPrefix": true,
	}
}

func testProxyPoolBody() map[string]interface{} {
	return map[string]interface{}{
		"id":                  "backend",
		"backends":            []interface{}{map[string]interface{}{"url": "http://192.0.2.10:8080", "weight": 3}},
		"balancer":            "round_robin",
		"maxIdleConnsPerHost": 8,
	}
}

type proxyCase struct {
	rpc  string
	call func(b *ProxyBinding) (map[string]interface{}, error)
	req  proto.Message
	resp proto.Message
}

// proxyCases covers the fourteen proxy operations: the call the front end
// makes, the request the service must see and the answer it gives.
func proxyCases() []proxyCase {
	return []proxyCase{
		{
			rpc: "CreateRoute",
			call: func(b *ProxyBinding) (map[string]interface{}, error) {
				return b.CreateRoute(map[string]interface{}{"route": testProxyRouteBody()})
			},
			req:  &platformv1.CreateProxyRouteRequest{Route: testProxyRoute()},
			resp: &platformv1.CreateProxyRouteResponse{Route: testProxyRoute(), Version: 7},
		},
		{
			rpc:  "GetRoute",
			call: func(b *ProxyBinding) (map[string]interface{}, error) { return b.GetRoute("api") },
			req:  &platformv1.GetProxyRouteRequest{Id: "api"},
			resp: &platformv1.GetProxyRouteResponse{Route: testProxyRoute()},
		},
		{
			rpc: "UpdateRoute",
			call: func(b *ProxyBinding) (map[string]interface{}, error) {
				return b.UpdateRoute(map[string]interface{}{"id": "api", "route": testProxyRouteBody()})
			},
			req:  &platformv1.UpdateProxyRouteRequest{Id: "api", Route: testProxyRoute()},
			resp: &platformv1.UpdateProxyRouteResponse{Route: testProxyRoute(), Version: 8},
		},
		{
			rpc:  "DeleteRoute",
			call: func(b *ProxyBinding) (map[string]interface{}, error) { return b.DeleteRoute("api") },
			req:  &platformv1.DeleteProxyRouteRequest{Id: "api"},
			resp: &platformv1.DeleteProxyRouteResponse{Version: 9},
		},
		{
			rpc:  "ListRoutes",
			call: (*ProxyBinding).ListRoutes,
			req:  &platformv1.ListProxyRoutesRequest{},
			resp: &platformv1.ListProxyRoutesResponse{Routes: []*platformv1.ProxyRoute{testProxyRoute()}, Version: 9},
		},
		{
			rpc: "CreatePool",
			call: func(b *ProxyBinding) (map[string]interface{}, error) {
				return b.CreatePool(map[string]interface{}{"pool": testProxyPoolBody()})
			},
			req:  &platformv1.CreateProxyPoolRequest{Pool: testProxyPool()},
			resp: &platformv1.CreateProxyPoolResponse{Pool: testProxyPool(), Version: 10},
		},
		{
			rpc:  "GetPool",
			call: func(b *ProxyBinding) (map[string]interface{}, error) { return b.GetPool("backend") },
			req:  &platformv1.GetProxyPoolRequest{Id: "backend"},
			resp: &platformv1.GetProxyPoolResponse{Pool: testProxyPool()},
		},
		{
			rpc: "UpdatePool",
			call: func(b *ProxyBinding) (map[string]interface{}, error) {
				return b.UpdatePool(map[string]interface{}{"id": "backend", "pool": testProxyPoolBody()})
			},
			req:  &platformv1.UpdateProxyPoolRequest{Id: "backend", Pool: testProxyPool()},
			resp: &platformv1.UpdateProxyPoolResponse{Pool: testProxyPool(), Version: 11},
		},
		{
			rpc:  "DeletePool",
			call: func(b *ProxyBinding) (map[string]interface{}, error) { return b.DeletePool("backend") },
			req:  &platformv1.DeleteProxyPoolRequest{Id: "backend"},
			resp: &platformv1.DeleteProxyPoolResponse{Version: 12},
		},
		{
			rpc:  "ListPools",
			call: (*ProxyBinding).ListPools,
			req:  &platformv1.ListProxyPoolsRequest{},
			resp: &platformv1.ListProxyPoolsResponse{Pools: []*platformv1.ProxyPool{testProxyPool()}, Version: 12},
		},
		{
			rpc:  "GetProxyConfig",
			call: (*ProxyBinding).GetProxyConfig,
			req:  &platformv1.GetProxyConfigRequest{},
			resp: &platformv1.GetProxyConfigResponse{
				Routes:  []*platformv1.ProxyRoute{testProxyRoute()},
				Pools:   []*platformv1.ProxyPool{testProxyPool()},
				Version: 12,
			},
		},
		{
			rpc:  "GetProxyStatus",
			call: (*ProxyBinding).GetProxyStatus,
			req:  &platformv1.GetProxyStatusRequest{},
			resp: &platformv1.GetProxyStatusResponse{Version: 12, RouteCount: 1, PoolCount: 1, UpdatedAt: 1700000000},
		},
		{
			rpc:  "ReloadProxyConfig",
			call: (*ProxyBinding).ReloadProxyConfig,
			req:  &platformv1.ReloadProxyConfigRequest{},
			resp: &platformv1.ReloadProxyConfigResponse{Version: 13},
		},
		{
			rpc:  "GetZoneMatrix",
			call: (*ProxyBinding).GetZoneMatrix,
			req:  &platformv1.GetProxyZoneMatrixRequest{},
			resp: &platformv1.GetProxyZoneMatrixResponse{
				Zones: []string{"dmz", "internal"},
				Pairs: []*platformv1.ProxyZonePair{{}},
			},
		},
	}
}

// Each operation reaches the rpc of its name with the request the front end
// asked for, and the service's answer comes back as a map.
func TestProxyBinding_SendsEachRequest(t *testing.T) {
	cases := proxyCases()
	if len(cases) != 14 {
		t.Fatalf("cases = %d, want the fourteen proxy operations", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.rpc, func(t *testing.T) {
			server := &proxyServer{responses: map[string]proto.Message{tc.rpc: tc.resp}}
			binding := proxyBindingOver(t, server)

			result, err := tc.call(binding)
			if err != nil {
				t.Fatalf("%s: %v", tc.rpc, err)
			}
			if len(server.calls) != 1 || server.calls[0] != tc.rpc {
				t.Fatalf("calls = %v, want [%s]", server.calls, tc.rpc)
			}
			if !proto.Equal(server.reqs[0], tc.req) {
				t.Fatalf("request = %v, want %v", server.reqs[0], tc.req)
			}
			want, err := protoToMap(tc.resp)
			if err != nil {
				t.Fatalf("protoToMap: %v", err)
			}
			if len(want) == 0 || !reflect.DeepEqual(result, want) {
				t.Fatalf("result = %#v, want %#v", result, want)
			}
		})
	}
}

// proxyBindingOverREST returns a ProxyBinding whose client reaches handler
// through the SDK's REST transport.
func proxyBindingOverREST(t *testing.T, handler http.HandlerFunc) *ProxyBinding {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/", handler)
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolREST),
		platform.WithRESTAddr(server.URL),
		platform.WithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	conn.SetClient(&cl)
	return NewProxyBinding(logger, conn)
}

// An update may name its target by the nested id alone, as the service
// allows: over REST, whose URL needs the request id, it still reaches that
// resource. Two ids that differ are both sent, one in the URL and one in the
// body, so the service can refuse them.
func TestProxyBinding_UpdateIDOverREST(t *testing.T) {
	updateRoute := func(b *ProxyBinding, id string) (map[string]interface{}, error) {
		body := map[string]interface{}{"route": testProxyRouteBody()}
		if id != "" {
			body["id"] = id
		}
		return b.UpdateRoute(body)
	}
	updatePool := func(b *ProxyBinding, id string) (map[string]interface{}, error) {
		body := map[string]interface{}{"pool": testProxyPoolBody()}
		if id != "" {
			body["id"] = id
		}
		return b.UpdatePool(body)
	}
	cases := []struct {
		name   string
		update func(b *ProxyBinding, id string) (map[string]interface{}, error)
		id     string
		path   string
		body   proto.Message // the transport moves the request id to the URL
	}{
		{"route id omitted", updateRoute, "", "/api/v1/proxy/routes/api", &platformv1.UpdateProxyRouteRequest{Route: testProxyRoute()}},
		{"route ids differ", updateRoute, "other", "/api/v1/proxy/routes/other", &platformv1.UpdateProxyRouteRequest{Route: testProxyRoute()}},
		{"pool id omitted", updatePool, "", "/api/v1/proxy/pools/backend", &platformv1.UpdateProxyPoolRequest{Pool: testProxyPool()}},
		{"pool ids differ", updatePool, "other", "/api/v1/proxy/pools/other", &platformv1.UpdateProxyPoolRequest{Pool: testProxyPool()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var target string
			var sent []byte
			binding := proxyBindingOverREST(t, func(w http.ResponseWriter, r *http.Request) {
				target = r.Method + " " + r.URL.Path
				sent, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"version":"8"}`)
			})

			if _, err := tc.update(binding, tc.id); err != nil {
				t.Fatalf("update: %v", err)
			}
			if want := "PUT " + tc.path; target != want {
				t.Fatalf("request = %q, want %q", target, want)
			}
			got := tc.body.ProtoReflect().New().Interface()
			if err := protojson.Unmarshal(sent, got); err != nil {
				t.Fatalf("decode the sent body %s: %v", sent, err)
			}
			if !proto.Equal(got, tc.body) {
				t.Fatalf("body = %v, want %v", got, tc.body)
			}
		})
	}
}

// The create and update operations of the front end's forms.
func proxyBodyCalls(binding *ProxyBinding) map[string]func(map[string]interface{}) (map[string]interface{}, error) {
	return map[string]func(map[string]interface{}) (map[string]interface{}, error){
		"CreateRoute": binding.CreateRoute,
		"UpdateRoute": binding.UpdateRoute,
		"CreatePool":  binding.CreatePool,
		"UpdatePool":  binding.UpdatePool,
	}
}

// A misspelt field is refused before any call, so a route or pool is never
// created without a setting the user asked for.
func TestProxyBinding_RefusesAnUnknownField(t *testing.T) {
	bodies := map[string]map[string]interface{}{
		"CreateRoute": {"route": map[string]interface{}{"id": "api", "stripPrefx": true}},
		"UpdateRoute": {"id": "api", "rotue": testProxyRouteBody()},
		"CreatePool":  {"pool": map[string]interface{}{"id": "backend", "balancr": "least_conn"}},
		"UpdatePool":  {"id": "backend", "pool": map[string]interface{}{"id": "backend", "maxIdleConns": 8}},
	}
	server := &proxyServer{}
	binding := proxyBindingOver(t, server)
	for name, call := range proxyBodyCalls(binding) {
		result, err := call(bodies[name])
		if err == nil || result != nil {
			t.Errorf("%s = %#v, %v; want an error and no result", name, result, err)
		}
	}
	if len(server.calls) != 0 {
		t.Fatalf("calls = %v, want none", server.calls)
	}
}

// A value of the wrong type is refused before any call.
func TestProxyBinding_RefusesAWrongType(t *testing.T) {
	bodies := map[string]map[string]interface{}{
		"CreateRoute": {"route": map[string]interface{}{"id": "api", "stripPrefix": "yes"}},
		"UpdateRoute": {"id": 7, "route": testProxyRouteBody()},
		"CreatePool":  {"pool": map[string]interface{}{"id": "backend", "maxIdleConnsPerHost": "many"}},
		"UpdatePool":  {"id": "backend", "pool": map[string]interface{}{"backends": "http://192.0.2.10"}},
	}
	server := &proxyServer{}
	binding := proxyBindingOver(t, server)
	for name, call := range proxyBodyCalls(binding) {
		result, err := call(bodies[name])
		if err == nil || result != nil {
			t.Errorf("%s = %#v, %v; want an error and no result", name, result, err)
		}
	}
	if len(server.calls) != 0 {
		t.Fatalf("calls = %v, want none", server.calls)
	}
}

// A refusal from the proxy service reaches the GUI with its gRPC code and
// message intact and no half-built result.
func TestProxyBinding_ReturnsTheRefusal(t *testing.T) {
	server := &proxyServer{err: status.Error(codes.PermissionDenied, "proxy:write required")}
	binding := proxyBindingOver(t, server)

	for _, tc := range proxyCases() {
		result, err := tc.call(binding)
		if result != nil {
			t.Errorf("%s result = %#v, want nil", tc.rpc, result)
		}
		if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "proxy:write required" {
			t.Errorf("%s err = %v, want PermissionDenied proxy:write required", tc.rpc, err)
		}
	}
	if len(server.calls) != 14 {
		t.Fatalf("calls = %v, want all fourteen", server.calls)
	}
}

func TestProxyBinding_NotConnected(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewProxyBinding(logger, NewConnectionBinding(logger))

	for _, tc := range proxyCases() {
		_, err := tc.call(binding)
		var notConnected *NotConnectedError
		if !errors.As(err, &notConnected) {
			t.Errorf("%s err = %v, want NotConnectedError", tc.rpc, err)
		}
	}
}

// Disconnecting while the views are calling the proxy neither races nor
// panics: each call is answered, or refused by name once the client is gone.
func TestProxyBinding_DisconnectDuringCalls(t *testing.T) {
	for range 50 {
		server := &proxyServer{responses: map[string]proto.Message{
			"GetProxyStatus": &platformv1.GetProxyStatusResponse{Version: 1},
		}}
		binding := proxyBindingOver(t, server)

		answered := make(chan struct{})
		refused := make(chan error, 1)
		go func() {
			defer close(refused)
			_, err := binding.GetProxyStatus()
			close(answered)
			for err == nil {
				_, err = binding.GetProxyStatus()
			}
			refused <- err
		}()

		<-answered
		if err := binding.conn.Disconnect(); err != nil {
			t.Fatalf("Disconnect: %v", err)
		}
		err := <-refused
		var notConnected *NotConnectedError
		var unavailable *ServiceUnavailableError
		if !errors.As(err, &notConnected) && !errors.As(err, &unavailable) {
			t.Fatalf("err = %v, want NotConnectedError or ServiceUnavailableError", err)
		}
	}
}

// closingClient is a client whose Close runs onClose.
type closingClient struct {
	platform.Client
	onClose func()
}

func (c *closingClient) Close() error {
	c.onClose()
	return nil
}

// Disconnect takes the client out before it closes it: a call that starts
// during the close is refused as not connected, and a client stored during the
// close is kept.
func TestConnectionBinding_DisconnectTakesTheClientOutFirst(t *testing.T) {
	conn := NewConnectionBinding(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var next platform.Client = &closingClient{onClose: func() {}}
	var closing platform.Client = &closingClient{onClose: func() {
		var notConnected *NotConnectedError
		if _, err := conn.loadClient(); !errors.As(err, &notConnected) {
			t.Errorf("loadClient during Close: err = %v, want NotConnectedError", err)
		}
		conn.SetClient(&next)
	}}
	conn.SetClient(&closing)

	if err := conn.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if got, err := conn.loadClient(); err != nil || got != &next {
		t.Fatalf("client after Disconnect = %p, %v, want the client stored meanwhile %p", got, err, &next)
	}
}

// A client that has been closed serves no services: Proxy() is nil, and
// every method refuses by name instead of dereferencing it.
func TestProxyBinding_ClosedClient(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(&embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	conn.SetClient(&cl)
	binding := NewProxyBinding(logger, conn)

	for _, tc := range proxyCases() {
		var unavailable *ServiceUnavailableError
		_, err := func() (result map[string]interface{}, err error) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s panicked: %v", tc.rpc, r)
				}
			}()
			return tc.call(binding)
		}()
		if !errors.As(err, &unavailable) || unavailable.Service != "Proxy" {
			t.Errorf("%s err = %v, want ServiceUnavailableError{Proxy}", tc.rpc, err)
		}
	}
}

// An open connection to a daemon without the proxy service: Proxy() is set,
// each call is answered Unimplemented, and every method refuses by name with
// no result.
func TestProxyBinding_NoProxyService(t *testing.T) {
	binding := proxyBindingOver(t, nil)
	if _, err := binding.getClient(); err != nil {
		t.Fatalf("getClient: %v, want the client of an open connection", err)
	}

	for _, tc := range proxyCases() {
		result, err := tc.call(binding)
		if result != nil {
			t.Errorf("%s result = %#v, want nil", tc.rpc, result)
		}
		var unavailable *ServiceUnavailableError
		if !errors.As(err, &unavailable) || unavailable.Service != "Proxy" {
			t.Errorf("%s err = %v, want ServiceUnavailableError{Proxy}", tc.rpc, err)
		}
		if status.Code(err) != codes.Unimplemented {
			t.Errorf("%s code = %v, want Unimplemented", tc.rpc, status.Code(err))
		}
	}
}
