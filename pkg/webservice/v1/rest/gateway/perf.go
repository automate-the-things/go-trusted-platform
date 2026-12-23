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
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// perfBasePath mounts the read-only datapath counters at the paths the
// daemon REST stack serves (pkg/api/rest/gateway_perf_handlers.go). POST
// /perf/flows, which installs flows on a live bridge, is not served here.
const perfBasePath = "/sdn/gateway/perf"

// ErrInvalidZone is the 400 a ?zone= that is not a conntrack zone
// (0-65535) answers.
type ErrInvalidZone struct {
	Value string
}

func (e *ErrInvalidZone) Error() string {
	return "zone must be 0-65535, got " + strconv.Quote(e.Value)
}

// PerfRouter wires the datapath and conntrack counters onto the
// in-process GatewayServiceServer.
type PerfRouter struct {
	logger          *logging.Logger
	server          platformv1.GatewayServiceServer
	respWriter      response.HttpWriter
	scopeAuthorizer middleware.ScopeAuthorizer
	systemTenant    func(http.Handler) http.Handler
	router.WebServiceRouter
}

// NewPerfRouter creates a perf router; a nil server answers 503.
func NewPerfRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *PerfRouter {
	return &PerfRouter{logger: logger, server: server, respWriter: respWriter}
}

// SetSystemTenantGuard sets the guard that admits only callers in the
// system tenant. Without one every route answers 403.
func (r *PerfRouter) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	r.systemTenant = guard
}

// SetScopeAuthorizer sets the authorizer that enforces each route's scope.
// Without one every route answers 403.
func (r *PerfRouter) SetScopeAuthorizer(authorizer middleware.ScopeAuthorizer) {
	r.scopeAuthorizer = authorizer
}

// requireScope admits a system tenant caller holding scope to handler.
func (r *PerfRouter) requireScope(scope string, handler http.HandlerFunc) http.Handler {
	return systemTenantScoped(r.systemTenant, r.scopeAuthorizer, scope, handler)
}

// RegisterRoutes mounts the perf routes. Both need the admin role (the
// parent's gate), the system tenant, and sdn:read.
//
//	GET /api/v1/sdn/gateway/perf/datapath  - GetPerfDatapath (?bridge=)
//	GET /api/v1/sdn/gateway/perf/conntrack - GetPerfConntrack (?zone=)
func (r *PerfRouter) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(perfBasePath).Subrouter()
	sr.Handle("/datapath", r.requireScope(scopeSDNRead, r.datapath)).Methods(http.MethodGet)
	sr.Handle("/conntrack", r.requireScope(scopeSDNRead, r.conntrack)).Methods(http.MethodGet)
}

func (r *PerfRouter) ensure(w http.ResponseWriter, req *http.Request) bool {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return false
	}
	return true
}

// query parses the request's query string and answers 400 when it is
// malformed. URL.Query drops a malformed pair, so ?zone=%zz would read the
// table of every zone instead of being refused.
func (r *PerfRouter) query(w http.ResponseWriter, req *http.Request) (url.Values, bool) {
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		r.respWriter.Error400(w, req, fmt.Errorf("malformed query string: %w", err))
		return nil, false
	}
	return q, true
}

func (r *PerfRouter) datapath(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	q, ok := r.query(w, req)
	if !ok {
		return
	}
	resp, err := r.server.GetPerfDatapath(req.Context(), &platformv1.GetPerfDatapathRequest{
		Bridge: q.Get("bridge"),
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, rest.PerfDatapathResponse{
		Hits:               resp.GetHits(),
		Misses:             resp.GetMisses(),
		Lost:               resp.GetLost(),
		OffloadedFlowCount: resp.GetOffloadedFlowCount(),
		HWOffloadEnabled:   resp.GetHwOffloadEnabled(),
		DatapathType:       resp.GetDatapathType(),
		Bridge:             resp.GetBridge(),
	})
}

func (r *PerfRouter) conntrack(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	q, ok := r.query(w, req)
	if !ok {
		return
	}
	in := &platformv1.GetPerfConntrackRequest{}
	if q.Has("zone") {
		value := q.Get("zone")
		parsed, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			r.respWriter.Error400(w, req, &ErrInvalidZone{Value: value})
			return
		}
		zone := uint32(parsed)
		in.Zone = &zone
	}
	resp, err := r.server.GetPerfConntrack(req.Context(), in)
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	perZone := resp.GetPerZone()
	if perZone == nil {
		perZone = map[uint32]uint64{}
	}
	r.respWriter.Success200(w, req, rest.PerfConntrackResponse{
		TotalEntries: resp.GetTotalEntries(),
		PerZone:      perZone,
	})
}
