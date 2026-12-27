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
	"net/http"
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

// nat64BasePath mounts the NAT64 status at the path the daemon REST stack
// serves (pkg/api/rest/gateway_nat64_handlers.go).
const nat64BasePath = "/sdn/gateway/nat64"

// NAT64Router wires GET /api/v1/sdn/gateway/nat64/status onto the
// in-process GatewayServiceServer.
type NAT64Router struct {
	logger          *logging.Logger
	server          platformv1.GatewayServiceServer
	respWriter      response.HttpWriter
	scopeAuthorizer middleware.ScopeAuthorizer
	systemTenant    func(http.Handler) http.Handler
	router.WebServiceRouter
}

// NewNAT64Router creates a NAT64 router; a nil server answers 503.
func NewNAT64Router(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *NAT64Router {
	return &NAT64Router{logger: logger, server: server, respWriter: respWriter}
}

// SetSystemTenantGuard sets the guard that admits only callers in the
// system tenant. Without one every route answers 403.
func (r *NAT64Router) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	r.systemTenant = guard
}

// SetScopeAuthorizer sets the authorizer that enforces each route's scope.
// Without one every route answers 403.
func (r *NAT64Router) SetScopeAuthorizer(authorizer middleware.ScopeAuthorizer) {
	r.scopeAuthorizer = authorizer
}

// requireScope admits a system tenant caller holding scope to handler.
func (r *NAT64Router) requireScope(scope string, handler http.HandlerFunc) http.Handler {
	return systemTenantScoped(r.systemTenant, r.scopeAuthorizer, scope, handler)
}

// RegisterRoutes mounts the NAT64 route. It needs the admin role (the
// parent's gate), the system tenant, and sdn:read.
//
//	GET /api/v1/sdn/gateway/nat64/status - GetNAT64Status
func (r *NAT64Router) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(nat64BasePath).Subrouter()
	sr.Handle("/status", r.requireScope(scopeSDNRead, r.status)).Methods(http.MethodGet)
}

func (r *NAT64Router) status(w http.ResponseWriter, req *http.Request) {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return
	}
	resp, err := r.server.GetNAT64Status(req.Context(), &platformv1.GetNAT64StatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	st := resp.GetStatus()
	out := rest.NAT64StatusResponse{
		Active:          st.GetActive(),
		InstancePresent: st.GetInstancePresent(),
		Prefix:          st.GetPrefix(),
		Instance:        st.GetInstance(),
		Sessions:        st.GetSessions(),
		Pool4Used:       st.GetPool4Used(),
		ModuleVersion:   st.GetModuleVersion(),
		FlowCount:       int(st.GetFlowCount()),
		LastError:       st.GetLastError(),
		Timestamp:       time.Now().UTC(),
	}
	if ts := st.GetLastReconcile(); ts != nil {
		out.LastReconcile = ts.AsTime()
	}
	r.respWriter.Success200(w, req, out)
}
