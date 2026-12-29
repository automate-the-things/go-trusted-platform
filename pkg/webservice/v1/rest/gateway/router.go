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

// Package gateway implements REST endpoints under /api/v1/gateway.
package gateway

import (
	"net/http"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const basePath = "/gateway"

// The sdn scopes of the gateway's operator routes, as on gRPC
// (pkg/api/grpc/method_permissions.go).
const (
	scopeSDNRead   = "sdn:read"
	scopeSDNWrite  = "sdn:write"
	scopeSDNDelete = "sdn:delete"
)

// operatorAccess holds the two checks an operator route makes behind the
// admin role: the system tenant, then the route's scope. The gateway, its
// telemetry and its address pools belong to the deployment, not to one
// tenant. A router that lacks either check answers every operator route 403.
type operatorAccess struct {
	systemTenant    func(http.Handler) http.Handler
	scopeAuthorizer middleware.ScopeAuthorizer
}

// SetSystemTenantGuard sets the guard that admits only callers in the
// system tenant. Without one every operator route answers 403.
func (a *operatorAccess) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	a.systemTenant = guard
}

// SetScopeAuthorizer sets the authorizer that enforces each operator
// route's scope. Without one every operator route answers 403.
func (a *operatorAccess) SetScopeAuthorizer(authorizer middleware.ScopeAuthorizer) {
	a.scopeAuthorizer = authorizer
}

// require admits to handler a system tenant caller holding scope.
func (a *operatorAccess) require(scope string, handler http.HandlerFunc) http.Handler {
	if a.systemTenant == nil || a.scopeAuthorizer == nil {
		return systemTenantOnly(nil, handler)
	}
	return a.systemTenant(a.scopeAuthorizer.RequireScope(scope)(handler))
}

// GatewayRouter wires REST endpoints onto a GatewayServiceServer.
type GatewayRouter struct {
	logger     *logging.Logger
	server     platformv1.GatewayServiceServer
	respWriter response.HttpWriter
	operatorAccess
	router.WebServiceRouter
}

// NewGatewayRouter creates a router.
func NewGatewayRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *GatewayRouter {
	return &GatewayRouter{logger: logger, server: server, respWriter: respWriter}
}

// RegisterRoutes mounts gateway routes. Each needs the admin role (the
// parent's gate), the system tenant and the scope of its RPC.
//
//	GET    /api/v1/gateway/status                   - GetGatewayStatus (sdn:read)
//	POST   /api/v1/gateway/mode                     - SetGatewayMode (sdn:write)
//	GET    /api/v1/gateway/bgp/status               - GetBGPStatus (sdn:read)
//	GET    /api/v1/gateway/bgp/peers                - ListBGPPeers (sdn:read)
//	GET    /api/v1/gateway/bgp/prefixes             - ListAnnouncedPrefixes (sdn:read)
//	POST   /api/v1/gateway/bgp/prefixes             - AnnouncePrefix (sdn:write)
//	DELETE /api/v1/gateway/bgp/prefixes             - WithdrawPrefix (?prefix=) (sdn:write)
//	GET    /api/v1/gateway/ipam/pools               - ListIPAMPools (sdn:read)
//	GET    /api/v1/gateway/ipam/allocations         - ListAllocations (?poolId=) (sdn:read)
//	POST   /api/v1/gateway/ipam/allocations         - AllocateIP (sdn:write)
//	DELETE /api/v1/gateway/ipam/allocations         - ReleaseIP (?ip=) (sdn:write)
func (r *GatewayRouter) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(basePath).Subrouter()
	sr.Handle("/status", r.require(scopeSDNRead, r.getStatus)).Methods("GET")
	sr.Handle("/mode", r.require(scopeSDNWrite, r.setMode)).Methods("POST")
	sr.Handle("/bgp/status", r.require(scopeSDNRead, r.getBGPStatus)).Methods("GET")
	sr.Handle("/bgp/peers", r.require(scopeSDNRead, r.listBGPPeers)).Methods("GET")
	sr.Handle("/bgp/prefixes", r.require(scopeSDNRead, r.listAnnouncedPrefixes)).Methods("GET")
	sr.Handle("/bgp/prefixes", r.require(scopeSDNWrite, r.announcePrefix)).Methods("POST")
	sr.Handle("/bgp/prefixes", r.require(scopeSDNWrite, r.withdrawPrefix)).Methods("DELETE")
	sr.Handle("/ipam/pools", r.require(scopeSDNRead, r.listIPAMPools)).Methods("GET")
	sr.Handle("/ipam/allocations", r.require(scopeSDNRead, r.listAllocations)).Methods("GET")
	sr.Handle("/ipam/allocations", r.require(scopeSDNWrite, r.allocateIP)).Methods("POST")
	sr.Handle("/ipam/allocations", r.require(scopeSDNWrite, r.releaseIP)).Methods("DELETE")
}

func (r *GatewayRouter) ensure(w http.ResponseWriter, req *http.Request) bool {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return false
	}
	return true
}

func (r *GatewayRouter) getStatus(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetGatewayStatus(req.Context(), &platformv1.GetGatewayStatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) setMode(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	pbReq := &platformv1.SetGatewayModeRequest{}
	if err := protorest.DecodeRequest(req, pbReq); err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	resp, err := r.server.SetGatewayMode(req.Context(), pbReq)
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) getBGPStatus(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetBGPStatus(req.Context(), &platformv1.GetBGPStatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) listBGPPeers(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListBGPPeers(req.Context(), &platformv1.ListBGPPeersRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) listAnnouncedPrefixes(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListAnnouncedPrefixes(req.Context(), &platformv1.ListAnnouncedPrefixesRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) announcePrefix(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	pbReq := &platformv1.AnnouncePrefixRequest{}
	if err := protorest.DecodeRequest(req, pbReq); err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	resp, err := r.server.AnnouncePrefix(req.Context(), pbReq)
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccessStatus(w, req, r.respWriter, http.StatusCreated, resp)
}

func (r *GatewayRouter) withdrawPrefix(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	prefix := req.URL.Query().Get("prefix")
	resp, err := r.server.WithdrawPrefix(req.Context(), &platformv1.WithdrawPrefixRequest{Prefix: prefix})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) listIPAMPools(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListIPAMPools(req.Context(), &platformv1.ListIPAMPoolsRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) listAllocations(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	// The pool filter arrives as ?poolId= (JS SDK) or ?pool_id= (the proto
	// field name, as the IPAM router reads it); empty lists every pool.
	q := req.URL.Query()
	poolID := q.Get("poolId")
	if poolID == "" {
		poolID = q.Get("pool_id")
	}
	resp, err := r.server.ListAllocations(req.Context(), &platformv1.ListAllocationsRequest{PoolId: poolID})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *GatewayRouter) allocateIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	pbReq := &platformv1.AllocateIPRequest{}
	if err := protorest.DecodeRequest(req, pbReq); err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	resp, err := r.server.AllocateIP(req.Context(), pbReq)
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccessStatus(w, req, r.respWriter, http.StatusCreated, resp)
}

func (r *GatewayRouter) releaseIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	ip := req.URL.Query().Get("ip")
	resp, err := r.server.ReleaseIP(req.Context(), &platformv1.ReleaseIPRequest{Ip: ip})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}
