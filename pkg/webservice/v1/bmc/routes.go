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

package bmc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gorilla/mux"
)

// RouteGuard wraps a BMC route's handler with the check its scope names.
// The web console passes the platform token's scope check; the daemon REST
// listener passes its REST ScopeGuard, which checks a bearer token's scopes
// or the verified operator client certificate.
type RouteGuard interface {
	Require(scope string, next http.HandlerFunc) http.HandlerFunc
}

// The BMC scopes, as the MCP tools and the gRPC service check them.
const (
	ScopeRead  = "bmc:read"
	ScopePower = "bmc:power"
	ScopeWrite = "bmc:write"
	ScopeMedia = "bmc:media"
	ScopeAdmin = "bmc:admin"
)

// longReplyWindow is how long the reply of a route that waits on the BMC may
// take. A certificate change restarts the BMC and waits up to five minutes
// for each certificate backend it tries, and a user change waits up to two
// minutes for the task the BMC answers with; both outlast the listener's
// write timeout, and so can an address discovery, which reads each network
// interface from the BMC in turn.
const longReplyWindow = 15 * time.Minute

// longReply lets next answer after the server's write timeout has passed.
// Without it the server drops the connection while the BMC still works, and
// the client never learns the result. A writer that cannot move its deadline
// still gets the reply.
func longReply(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(longReplyWindow))
		next(w, r)
	}
}

// RegisterRoutes mounts the twenty-three BMC routes on api (a router whose paths
// are relative to /api/v1), each behind guard with its scope: reads under
// bmc:read, power on under bmc:write and the other power actions under
// bmc:power, the boot device under bmc:write,
// virtual media under bmc:media, and provisioning, certificates, enrolment
// and users under bmc:admin. The web console and the daemon REST listener
// share this one table.
//
// It returns the provision routes, so a caller can report them as not
// configured when no bare metal backend is wired.
func RegisterRoutes(api *mux.Router, h RestHandler, guard RouteGuard) (provisionRoutes []*mux.Route) {
	route := func(path, method, scope string, fn http.HandlerFunc) *mux.Route {
		return api.HandleFunc(path, guard.Require(scope, fn)).Methods(method)
	}
	const profile = "/bmc/{profileID:[0-9]+}"
	api.HandleFunc(profile+"/power", powerActionRoute(h, guard)).Methods(http.MethodPost)
	route(profile+"/power", http.MethodGet, ScopeRead, h.PowerStatus)
	route(profile+"/boot-device", http.MethodPost, ScopeWrite, h.SetBootDevice)
	route(profile+"/boot-device", http.MethodGet, ScopeRead, h.GetBootDevice)
	route(profile+"/virtual-media", http.MethodPost, ScopeMedia, h.MountISO)
	route(profile+"/virtual-media", http.MethodDelete, ScopeMedia, h.UnmountISO)
	route(profile+"/virtual-media", http.MethodGet, ScopeRead, h.VirtualMediaStatus)
	route(profile+"/sensors", http.MethodGet, ScopeRead, h.GetSensors)
	route(profile+"/system-info", http.MethodGet, ScopeRead, h.GetSystemInfo)
	route(profile+"/macs", http.MethodGet, ScopeRead, longReply(h.DiscoverMACs))
	provisionRoutes = append(provisionRoutes,
		route(profile+"/provision", http.MethodPost, ScopeAdmin, h.Provision),
		route(profile+"/provision", http.MethodGet, ScopeRead, h.ProvisionStatus))
	route(profile+"/enroll", http.MethodPost, ScopeAdmin, longReply(h.EnrollBMC))
	route(profile+"/cert/restore", http.MethodPost, ScopeAdmin, longReply(h.RestoreBMC))
	route(profile+"/cert", http.MethodGet, ScopeRead, h.GetWebCertificate)
	route(profile+"/cert", http.MethodPut, ScopeAdmin, longReply(h.ReplaceWebCertificate))
	route(profile+"/users", http.MethodGet, ScopeRead, h.ListUsers)
	route(profile+"/users", http.MethodPost, ScopeAdmin, longReply(h.CreateUser))
	route(profile+"/users/{slot:[0-9]+}", http.MethodDelete, ScopeAdmin, longReply(h.DeleteUser))
	route(profile+"/users/{slot:[0-9]+}/password", http.MethodPut, ScopeAdmin, longReply(h.SetUserPassword))
	// The toggles match any slot text, so a malformed slot reaches the
	// handler behind the scope guard and is answered 400, not 404.
	route(profile+"/users/{slot}/enable", http.MethodPost, ScopeAdmin, longReply(h.EnableUser))
	route(profile+"/users/{slot}/disable", http.MethodPost, ScopeAdmin, longReply(h.DisableUser))
	route(profile+"/users/{slot:[0-9]+}/privilege", http.MethodPut, ScopeAdmin, longReply(h.SetUserPrivilege))
	return provisionRoutes
}

// maxPowerActionBody bounds the power action body the route reads to pick
// the scope. A larger body is refused with 413, not truncated: a truncated
// prefix could decode to an action the full body does not carry.
const maxPowerActionBody = 1 << 16

// powerActionRoute checks a power action's scope by its action, as the gRPC
// service does: PowerOn needs bmc:write, off, reset and cycle need
// bmc:power. It reads the body to find the action and restores it for the
// handler, which decodes and validates it.
func powerActionRoute(h RestHandler, guard RouteGuard) http.HandlerFunc {
	powerOn := guard.Require(ScopeWrite, h.PowerAction)
	powerOther := guard.Require(ScopePower, h.PowerAction)
	return func(w http.ResponseWriter, r *http.Request) {
		// Read one byte past the limit so an oversized body is seen, not cut.
		body, err := io.ReadAll(io.LimitReader(r.Body, maxPowerActionBody+1))
		if err != nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		if len(body) > maxPowerActionBody {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		// The scope check and the handler must see the same action: decode
		// the one JSON value strictly and refuse trailing data before any
		// guard runs.
		var req PowerActionRequest
		if err := decodeSingleJSON(bytes.NewReader(body), &req); err != nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if req.Action == "on" {
			powerOn(w, r)
			return
		}
		powerOther(w, r)
	}
}

// errTrailingData reports a JSON body that carries data after its one value.
var errTrailingData = errors.New("unexpected data after the JSON value")

// decodeSingleJSON decodes exactly one JSON value from r into v and refuses
// any data after it, so every reader of the body sees the same value.
func decodeSingleJSON(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errTrailingData
	}
	return nil
}
