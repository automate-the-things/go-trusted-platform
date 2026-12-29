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

package rest

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/gorilla/mux"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// ServiceReadServers are the in-process gRPC servers behind the reads the
// SDK's REST transport makes at the web service's paths. A nil server leaves
// its route answering 503 with the reason SERVICE_NOT_CONFIGURED.
type ServiceReadServers struct {
	EAB        platformv1.EABServiceServer
	Gateway    platformv1.GatewayServiceServer
	IDevID     platformv1.IDevIDServiceServer
	Invitation platformv1.InvitationServiceServer
	Overlay    platformv1.OverlayServiceServer
}

// readQueryName gives a query parameter of a read the request field it fills,
// where the two names differ. enumPrefix, when set, is put before a value that
// is given by its short name (status=active).
type readQueryName struct {
	field      string
	enumPrefix string
}

// Query names of the two lists; they are the names the web service reads.
var (
	eabListQuery = map[string]readQueryName{
		"status":    {field: "status_filter", enumPrefix: "EAB_CREDENTIAL_STATUS_"},
		"page":      {field: "pagination.page"},
		"page_size": {field: "pagination.page_size"},
	}
	invitationListQuery = map[string]readQueryName{
		"status":    {field: "status_filter", enumPrefix: "INVITATION_STATUS_"},
		"email":     {field: "email_filter"},
		"page":      {field: "pagination.page"},
		"page_size": {field: "pagination.page_size"},
	}
)

// RegisterServiceReadRoutes mounts on router the reads servers answers:
//
//	GET /api/v1/eab/credentials  - EABService.ListCredentials
//	GET /api/v1/gateway/status   - GatewayService.GetGatewayStatus
//	GET /api/v1/idevid/info      - IDevIDService.GetIDevIDInfo
//	GET /api/v1/invitations      - InvitationService.ListInvitations
//	GET /api/v1/overlay/status   - OverlayService.GetOverlayStatus
//
// The routes check no credential themselves: router authenticates the caller,
// requires each RPC's scope and puts the caller into the request context, by
// which the services bind the tenant.
func RegisterServiceReadRoutes(router *mux.Router, servers ServiceReadServers, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	out := protoResponder{logger: logger}
	router.HandleFunc(appAPIRoot+"/eab/credentials", readRoute(out, "eab", servers.EAB, eabListQuery,
		platformv1.EABServiceServer.ListCredentials)).Methods(http.MethodGet)
	router.HandleFunc(appAPIRoot+"/gateway/status", readRoute(out, "gateway", servers.Gateway, nil,
		platformv1.GatewayServiceServer.GetGatewayStatus)).Methods(http.MethodGet)
	router.HandleFunc(appAPIRoot+"/idevid/info", readRoute(out, "idevid", servers.IDevID, nil,
		platformv1.IDevIDServiceServer.GetIDevIDInfo)).Methods(http.MethodGet)
	router.HandleFunc(appAPIRoot+"/invitations", readRoute(out, "invitation", servers.Invitation, invitationListQuery,
		platformv1.InvitationServiceServer.ListInvitations)).Methods(http.MethodGet)
	router.HandleFunc(appAPIRoot+"/overlay/status", readRoute(out, "overlay", servers.Overlay, nil,
		platformv1.OverlayServiceServer.GetOverlayStatus)).Methods(http.MethodGet)
}

// readRoute serves one read of server, named service in the answer that says
// it is not configured.
func readRoute[Svc comparable, Req any, PReq interface {
	*Req
	proto.Message
}, Resp proto.Message](out protoResponder, service string, server Svc, names map[string]readQueryName, rpc func(Svc, context.Context, PReq) (Resp, error)) http.HandlerFunc {
	serve := protoRPC(out, func() (Svc, error) {
		var absent Svc
		if server == absent {
			return absent, ErrAppServiceUnavailable{Service: service}
		}
		return server, nil
	}, rpc)
	return func(w http.ResponseWriter, r *http.Request) {
		if len(names) == 0 || r.URL.RawQuery == "" {
			serve(w, r)
			return
		}
		renamed := r.Clone(r.Context())
		renamed.URL.RawQuery = renameReadQuery(r.URL.Query(), names).Encode()
		serve(w, renamed)
	}
}

// renameReadQuery returns query with each parameter in names under the name of
// its request field. An empty value is no filter and is left out.
func renameReadQuery(query url.Values, names map[string]readQueryName) url.Values {
	renamed := make(url.Values, len(query))
	for name, values := range query {
		to, ok := names[name]
		if !ok {
			to = readQueryName{field: name}
		}
		for _, value := range values {
			if value == "" {
				continue
			}
			if to.enumPrefix != "" {
				value = strings.ToUpper(value)
				if !strings.HasPrefix(value, to.enumPrefix) {
					value = to.enumPrefix + value
				}
			}
			renamed.Add(to.field, value)
		}
	}
	return renamed
}
