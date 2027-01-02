// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"net/netip"
	"net/url"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// overlayBasePath mounts the admitted-VTEP reads at the paths the daemon
// REST stack serves (pkg/api/rest/gateway_handlers.go).
const overlayBasePath = "/sdn/gateway/overlay"

// VTEPRouter serves the VTEPs a gateway reported as admitted to its overlay.
// The answers are the protobuf JSON of the RPCs, so a 64-bit device or
// profile id is a decimal string.
type VTEPRouter struct {
	logger     *logging.Logger
	server     platformv1.GatewayServiceServer
	respWriter response.HttpWriter
	operatorAccess
	router.WebServiceRouter
}

// NewVTEPRouter creates an admitted-VTEP router; a nil server answers 503.
func NewVTEPRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *VTEPRouter {
	return &VTEPRouter{logger: logger, server: server, respWriter: respWriter}
}

// RegisterRoutes mounts the admitted-VTEP reads. Each needs the admin role
// (the parent's gate), the system tenant and sdn:read. gateway_id names the
// reporting gateway; without it the gateway of this node answers.
//
//	GET /api/v1/sdn/gateway/overlay/vteps        - ListGatewayAdmittedVTEPs (?gateway_id=)
//	GET /api/v1/sdn/gateway/overlay/vteps/{vtep} - GetGatewayAdmittedVTEP (?gateway_id=)
func (r *VTEPRouter) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(overlayBasePath).Subrouter()
	sr.Handle("/vteps", r.require(scopeSDNRead, r.list)).Methods(http.MethodGet)
	sr.Handle("/vteps/{vtep}", r.require(scopeSDNRead, r.get)).Methods(http.MethodGet)
}

// gatewayID returns the request's gateway_id. It answers 503 without a
// server and 400 for a malformed query string, and then reports false.
// URL.Query drops a malformed pair, so ?gateway_id=%zz would read this
// node's gateway instead of being refused.
func (r *VTEPRouter) gatewayID(w http.ResponseWriter, req *http.Request) (string, bool) {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return "", false
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		r.respWriter.Error400(w, req, fmt.Errorf("malformed query string: %w", err))
		return "", false
	}
	return q.Get("gateway_id"), true
}

func (r *VTEPRouter) list(w http.ResponseWriter, req *http.Request) {
	gatewayID, ok := r.gatewayID(w, req)
	if !ok {
		return
	}
	resp, err := r.server.ListGatewayAdmittedVTEPs(req.Context(), &platformv1.ListGatewayAdmittedVTEPsRequest{
		GatewayId: gatewayID,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

// get reads one VTEP. The RPC compares the address as text with the one the
// gateway reported, so the address is sent in its canonical form.
func (r *VTEPRouter) get(w http.ResponseWriter, req *http.Request) {
	gatewayID, ok := r.gatewayID(w, req)
	if !ok {
		return
	}
	raw := mux.Vars(req)["vtep"]
	vtep, err := netip.ParseAddr(raw)
	if err != nil || vtep.Zone() != "" {
		r.respWriter.Error400(w, req, rest.ErrInvalidIPAddress{IP: raw})
		return
	}
	resp, err := r.server.GetGatewayAdmittedVTEP(req.Context(), &platformv1.GetGatewayAdmittedVTEPRequest{
		GatewayId: gatewayID,
		Vtep:      vtep.Unmap().String(),
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}
