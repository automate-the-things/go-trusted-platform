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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// perfBasePath mounts the flow measurement and the datapath counters at the
// paths the daemon REST stack serves
// (pkg/api/rest/gateway_perf_handlers.go).
const perfBasePath = "/sdn/gateway/perf"

const (
	// maxPerfFlowsBody caps the flow measurement's body: a count, a flag and
	// a bridge name.
	maxPerfFlowsBody = 4 << 10

	// perfFlowsRunTimeout bounds one flow measurement.
	perfFlowsRunTimeout = 60 * time.Second

	// perfFlowsReplyWindow is how long the measurement's reply may take. The
	// run is followed by a delete of its flows with 30 seconds of its own,
	// and both together outlast the server's write timeout.
	perfFlowsReplyWindow = 2 * time.Minute
)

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
	logger       *logging.Logger
	server       platformv1.GatewayServiceServer
	respWriter   response.HttpWriter
	systemTenant func(http.Handler) http.Handler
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
// system tenant; the caller composes any further check into it, as the
// web service does with the route's sdn scope. Without one every route
// answers 403.
func (r *PerfRouter) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	r.systemTenant = guard
}

// RegisterRoutes mounts the perf routes. Each needs the admin role (the
// parent's gate) and the system tenant guard. The flow measurement installs
// flows on a live bridge and removes them, so it is a POST.
//
//	POST /api/v1/sdn/gateway/perf/flows     - GetPerfFlows
//	GET  /api/v1/sdn/gateway/perf/datapath  - GetPerfDatapath (?bridge=)
//	GET  /api/v1/sdn/gateway/perf/conntrack - GetPerfConntrack (?zone=)
func (r *PerfRouter) RegisterRoutes(parent *mux.Router) {
	sr := parent.PathPrefix(perfBasePath).Subrouter()
	sr.Handle("/flows", systemTenantOnly(r.systemTenant, r.flows)).Methods(http.MethodPost)
	sr.Handle("/datapath", systemTenantOnly(r.systemTenant, r.datapath)).Methods(http.MethodGet)
	sr.Handle("/conntrack", systemTenantOnly(r.systemTenant, r.conntrack)).Methods(http.MethodGet)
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

// decodeFlows reads the measurement's body: one JSON object of at most
// maxPerfFlowsBody bytes with known fields only and nothing after it. Any
// other body answers 400 and reports false.
func (r *PerfRouter) decodeFlows(w http.ResponseWriter, req *http.Request, body *rest.PerfFlowsRequest) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxPerfFlowsBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(body)
	if err == nil {
		// The decoder stops at the end of the value; reading to EOF is what
		// sees a second value and applies the cap to what follows.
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

// flows runs one flow measurement. The service removes the run's flows even
// when the run is cut short, and answers an error then.
func (r *PerfRouter) flows(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	var body rest.PerfFlowsRequest
	if !r.decodeFlows(w, req, &body) {
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(perfFlowsReplyWindow)); err != nil {
		r.logger.Warnf("gateway perf: cannot extend the reply deadline: %v", err)
	}
	ctx, cancel := context.WithTimeout(req.Context(), perfFlowsRunTimeout)
	defer cancel()
	resp, err := r.server.GetPerfFlows(ctx, &platformv1.GetPerfFlowsRequest{
		Count:  body.Count,
		Batch:  body.Batch,
		Bridge: body.Bridge,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, rest.PerfFlowsResponse{
		Installed:      resp.GetInstalled(),
		DurationNs:     resp.GetDurationNs(),
		FlowsPerSecond: resp.GetFlowsPerSecond(),
		Batched:        resp.GetBatched(),
		Bridge:         resp.GetBridge(),
	})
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
