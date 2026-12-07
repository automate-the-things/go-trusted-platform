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
	"net"
	"net/http"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// SnapshotRouter serves the gateway snapshot and admitted VTEP reads of
// GatewayService on the web service, so the console reaches them through
// the SDK (#2051). The admitted VTEP paths match the daemon transport's.
//
// The routes expose overlay topology, so the caller mounts them behind the
// admin gate, as it does the rest of the gateway routes.
type SnapshotRouter struct {
	logger     *logging.Logger
	server     platformv1.GatewayServiceServer
	respWriter response.HttpWriter
}

// NewSnapshotRouter builds the router over the gateway service server; a
// nil server answers 503 on every route.
func NewSnapshotRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *SnapshotRouter {
	return &SnapshotRouter{logger: logger, server: server, respWriter: respWriter}
}

// RegisterRoutes mounts the four reads on parent, which is the /api/v1
// subrouter.
func (r *SnapshotRouter) RegisterRoutes(parent *mux.Router) {
	parent.HandleFunc(basePath+"/snapshots", r.listSnapshots).Methods(http.MethodGet)
	parent.HandleFunc(basePath+"/snapshots/{gateway_id}", r.getSnapshot).Methods(http.MethodGet)
	parent.HandleFunc("/sdn/gateway/overlay/vteps", r.listAdmittedVTEPs).Methods(http.MethodGet)
	parent.HandleFunc("/sdn/gateway/overlay/vteps/{vtep}", r.getAdmittedVTEP).Methods(http.MethodGet)
}

func (r *SnapshotRouter) ensure(w http.ResponseWriter, req *http.Request) bool {
	if r.server == nil {
		protorest.WriteError(w, req, r.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return false
	}
	return true
}

func (r *SnapshotRouter) listSnapshots(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListGatewaySnapshots(req.Context(), &platformv1.ListGatewaySnapshotsRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *SnapshotRouter) getSnapshot(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetGatewaySnapshot(req.Context(), &platformv1.GetGatewaySnapshotRequest{
		GatewayId: mux.Vars(req)["gateway_id"],
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *SnapshotRouter) listAdmittedVTEPs(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListGatewayAdmittedVTEPs(req.Context(), &platformv1.ListGatewayAdmittedVTEPsRequest{
		GatewayId: req.URL.Query().Get("gateway_id"),
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}

func (r *SnapshotRouter) getAdmittedVTEP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	vtep := mux.Vars(req)["vtep"]
	if net.ParseIP(vtep) == nil {
		protorest.WriteError(w, req, r.respWriter,
			status.Errorf(codes.InvalidArgument, "invalid VTEP address %q", vtep))
		return
	}
	resp, err := r.server.GetGatewayAdmittedVTEP(req.Context(), &platformv1.GetGatewayAdmittedVTEPRequest{
		GatewayId: req.URL.Query().Get("gateway_id"),
		Vtep:      vtep,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, req, r.respWriter, resp)
}
