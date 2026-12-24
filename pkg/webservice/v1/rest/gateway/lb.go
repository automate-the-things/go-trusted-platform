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

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// lbBasePath mounts the load balancer VIP surface at the paths the daemon
// REST stack serves (pkg/api/rest/gateway_lb_handlers.go), with its wire
// types, so a client reads either surface's answer with one type.
const lbBasePath = "/sdn/gateway/lb"

// errInvalidPort is the 400 a path or body port outside 1-65535 answers.
// It is refused before the backend is called, so a value never wraps on
// conversion to the 16-bit port.
type errInvalidPort struct {
	// Field names the port that was refused ("port", "backend port").
	Field string
}

func (e *errInvalidPort) Error() string {
	return e.Field + " must be 1-65535"
}

// The IAM scopes the load balancer, NAT64 and perf routes need, as on gRPC
// (pkg/api/grpc/method_permissions.go): reads need sdn:read; adding a VIP
// and replacing its backends need sdn:write; removing a VIP needs
// sdn:delete.
const (
	scopeSDNRead   = "sdn:read"
	scopeSDNWrite  = "sdn:write"
	scopeSDNDelete = "sdn:delete"
)

// systemTenantScoped wraps handler in guard, the check that admits only
// callers of the system tenant, and then in authorizer's check for scope.
// The load balancer, NAT64 translator and datapath counters are one shared
// gateway with no tenant filter, so an admin of another tenant must not
// reach them, and an admin token must hold the operation's scope, so one
// limited to sdn:read cannot change a VIP. With no guard or no authorizer
// (the legacy JWT handler, whose role-only session carries no scopes)
// every route fails closed with 403.
func systemTenantScoped(
	guard func(http.Handler) http.Handler,
	authorizer middleware.ScopeAuthorizer,
	scope string,
	handler http.HandlerFunc,
) http.Handler {
	if guard == nil || authorizer == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}
	return guard(authorizer.RequireScope(scope)(handler))
}

// clampUint16 narrows a proto uint32 to the 16-bit REST field; the
// service never reports a value above it.
func clampUint16(v uint32) uint16 {
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

// LBRouter wires the /api/v1/sdn/gateway/lb VIP surface onto the
// in-process GatewayServiceServer.
type LBRouter struct {
	logger          *logging.Logger
	server          platformv1.GatewayServiceServer
	respWriter      response.HttpWriter
	scopeAuthorizer middleware.ScopeAuthorizer
	systemTenant    func(http.Handler) http.Handler
	router.WebServiceRouter
}

// NewLBRouter creates a load balancer router; a nil server answers every
// route 503.
func NewLBRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *LBRouter {
	return &LBRouter{logger: logger, server: server, respWriter: respWriter}
}

// SetSystemTenantGuard sets the guard that admits only callers in the
// system tenant. Without one every route answers 403.
func (r *LBRouter) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	r.systemTenant = guard
}

// SetScopeAuthorizer sets the authorizer that enforces each route's scope.
// Without one every route answers 403.
func (r *LBRouter) SetScopeAuthorizer(authorizer middleware.ScopeAuthorizer) {
	r.scopeAuthorizer = authorizer
}

// requireScope admits a system tenant caller holding scope to handler.
func (r *LBRouter) requireScope(scope string, handler http.HandlerFunc) http.Handler {
	return systemTenantScoped(r.systemTenant, r.scopeAuthorizer, scope, handler)
}

// RegisterRoutes mounts the load balancer routes. Each needs the admin
// role (the parent's gate), the system tenant, and its scope: AddVIP and
// SetVIPBackends sdn:write, RemoveVIP sdn:delete, the reads sdn:read.
//
//	POST   /api/v1/sdn/gateway/lb/vips                                     - AddVIP
//	GET    /api/v1/sdn/gateway/lb/vips                                     - ListVIPs
//	GET    /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}          - GetVIP
//	DELETE /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}          - RemoveVIP
//	PUT    /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}/backends - SetVIPBackends
//	GET    /api/v1/sdn/gateway/lb/status                                   - GetLBStatus
func (r *LBRouter) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(lbBasePath).Subrouter()
	sr.Handle("/vips", r.requireScope(scopeSDNWrite, r.addVIP)).Methods(http.MethodPost)
	sr.Handle("/vips", r.requireScope(scopeSDNRead, r.listVIPs)).Methods(http.MethodGet)
	sr.Handle("/vips/{protocol}/{address}/{port}", r.requireScope(scopeSDNRead, r.getVIP)).Methods(http.MethodGet)
	sr.Handle("/vips/{protocol}/{address}/{port}", r.requireScope(scopeSDNDelete, r.removeVIP)).Methods(http.MethodDelete)
	sr.Handle("/vips/{protocol}/{address}/{port}/backends", r.requireScope(scopeSDNWrite, r.setBackends)).Methods(http.MethodPut)
	sr.Handle("/status", r.requireScope(scopeSDNRead, r.status)).Methods(http.MethodGet)
}

func (r *LBRouter) ensure(w http.ResponseWriter, req *http.Request) bool {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return false
	}
	return true
}

// maxLBRequestBody caps the add and replace bodies. The load balancer's
// per-VIP backend cap (max-backends) is operator configuration with no upper
// bound, so the bound that matters is the gRPC transport's, the other way to
// set backends: grpc-go's default 4 MiB receive limit holds at most about
// 84,000 backends at 50 or more bytes each in protobuf, and the JSON form of
// a backend is at most about 95 bytes, so 8 MiB admits every VIP the gRPC
// transport admits while bounding what the decoder reads.
const maxLBRequestBody = 8 << 20

// errTrailingBody refuses a body that carries more than one JSON value.
var errTrailingBody = errors.New("unexpected data after the JSON value")

// decode reads a JSON body of at most maxLBRequestBody bytes into v. The
// body must end after its one JSON value: the decoder stops at the end of
// that value, so without reading to EOF the cap would not see what follows.
// A body that is malformed or too large answers 400, as the other bounded
// bodies of this server do, and reports false.
func (r *LBRouter) decode(w http.ResponseWriter, req *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxLBRequestBody))
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); err == nil {
			err = errTrailingBody
		} else if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		r.respWriter.Error400(w, req, &protorest.ErrInvalidJSON{Cause: err})
		return false
	}
	return true
}

// vipTarget reads the {protocol}/{address}/{port} path variables. A port
// outside 1-65535 answers 400 and reports false.
func (r *LBRouter) vipTarget(w http.ResponseWriter, req *http.Request) (protocol, address string, port uint32, ok bool) {
	vars := mux.Vars(req)
	parsed, err := strconv.ParseUint(vars["port"], 10, 16)
	if err != nil || parsed == 0 {
		r.respWriter.Error400(w, req, &errInvalidPort{Field: "port"})
		return "", "", 0, false
	}
	return vars["protocol"], vars["address"], uint32(parsed), true
}

// backendsToProto converts REST backends to proto backends. A backend port
// of 0 answers 400 and reports false; the uint16 field already refuses a
// value above 65535 when the body is decoded.
func (r *LBRouter) backendsToProto(w http.ResponseWriter, req *http.Request, backends []rest.LBBackend) ([]*platformv1.VIPBackend, bool) {
	out := make([]*platformv1.VIPBackend, 0, len(backends))
	for _, b := range backends {
		if b.Port == 0 {
			r.respWriter.Error400(w, req, &errInvalidPort{Field: "backend port"})
			return nil, false
		}
		out = append(out, &platformv1.VIPBackend{
			Address: b.Address,
			Port:    uint32(b.Port),
			Weight:  uint32(b.Weight),
		})
	}
	return out, true
}

// vipStatusFromProto converts a proto VIP status to the REST shape the
// daemon REST stack answers (pkg/api/daemon/rest_gateway_lb.go).
func vipStatusFromProto(s *platformv1.VIPStatus) rest.LBVIPResponse {
	cfg := s.GetVip()
	out := rest.LBVIPResponse{
		Address:   cfg.GetAddress(),
		Port:      clampUint16(cfg.GetPort()),
		Protocol:  cfg.GetProtocol(),
		Algorithm: cfg.GetAlgorithm(),
		CTZone:    clampUint16(s.GetCtZone()),
		GroupID:   s.GetGroupId(),
		Backends:  make([]rest.LBBackendStatus, 0, len(s.GetBackends())),
	}
	for _, b := range s.GetBackends() {
		out.Backends = append(out.Backends, rest.LBBackendStatus{
			Backend: rest.LBBackend{
				Address: b.GetBackend().GetAddress(),
				Port:    clampUint16(b.GetBackend().GetPort()),
				Weight:  clampUint16(b.GetBackend().GetWeight()),
			},
			Healthy: b.GetHealthy(),
		})
	}
	return out
}

func (r *LBRouter) addVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	var body rest.LBVIPRequest
	if !r.decode(w, req, &body) {
		return
	}
	if body.Port == 0 {
		r.respWriter.Error400(w, req, &errInvalidPort{Field: "port"})
		return
	}
	backends, ok := r.backendsToProto(w, req, body.Backends)
	if !ok {
		return
	}
	resp, err := r.server.AddVIP(req.Context(), &platformv1.AddVIPRequest{
		Vip: &platformv1.VIPConfig{
			Address:   body.Address,
			Port:      uint32(body.Port),
			Protocol:  body.Protocol,
			Algorithm: body.Algorithm,
			Backends:  backends,
		},
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success201(w, req, vipStatusFromProto(resp.GetVip()))
}

func (r *LBRouter) listVIPs(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListVIPs(req.Context(), &platformv1.ListVIPsRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	vips := make([]rest.LBVIPResponse, 0, len(resp.GetVips()))
	for _, v := range resp.GetVips() {
		vips = append(vips, vipStatusFromProto(v))
	}
	r.respWriter.Success200(w, req, rest.LBVIPListResponse{
		VIPs:      vips,
		Count:     len(vips),
		Timestamp: time.Now().UTC(),
	})
}

func (r *LBRouter) getVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, ok := r.vipTarget(w, req)
	if !ok {
		return
	}
	resp, err := r.server.GetVIP(req.Context(), &platformv1.GetVIPRequest{
		Protocol: protocol,
		Address:  address,
		Port:     port,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, vipStatusFromProto(resp.GetVip()))
}

func (r *LBRouter) removeVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, ok := r.vipTarget(w, req)
	if !ok {
		return
	}
	if _, err := r.server.RemoveVIP(req.Context(), &platformv1.RemoveVIPRequest{
		Protocol: protocol,
		Address:  address,
		Port:     port,
	}); err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, rest.GatewayActionResponse{
		ResourceID:   protocol + "/" + address + ":" + strconv.FormatUint(uint64(port), 10),
		ResourceType: "vip",
		Action:       "remove",
		Success:      true,
	})
}

func (r *LBRouter) setBackends(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, ok := r.vipTarget(w, req)
	if !ok {
		return
	}
	var body rest.LBSetBackendsRequest
	if !r.decode(w, req, &body) {
		return
	}
	backends, ok := r.backendsToProto(w, req, body.Backends)
	if !ok {
		return
	}
	resp, err := r.server.SetVIPBackends(req.Context(), &platformv1.SetVIPBackendsRequest{
		Protocol: protocol,
		Address:  address,
		Port:     port,
		Backends: backends,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, vipStatusFromProto(resp.GetVip()))
}

func (r *LBRouter) status(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetLBStatus(req.Context(), &platformv1.GetLBStatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	st := resp.GetStatus()
	out := rest.LBStatusResponse{
		Active:          st.GetActive(),
		VIPCount:        int(st.GetVipCount()),
		HealthyBackends: int(st.GetHealthyBackends()),
		TotalBackends:   int(st.GetTotalBackends()),
		Timestamp:       time.Now().UTC(),
	}
	if ts := st.GetLastReconcile(); ts != nil {
		out.LastReconcile = ts.AsTime()
	}
	r.respWriter.Success200(w, req, out)
}
