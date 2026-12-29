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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// invitationReadStub records the list request it is asked.
type invitationReadStub struct {
	platformv1.UnimplementedInvitationServiceServer
	asked *platformv1.ListInvitationsRequest
}

func (s *invitationReadStub) ListInvitations(_ context.Context, req *platformv1.ListInvitationsRequest) (*platformv1.ListInvitationsResponse, error) {
	s.asked = req
	return &platformv1.ListInvitationsResponse{}, nil
}

func serviceRead(servers ServiceReadServers, target string) *httptest.ResponseRecorder {
	router := mux.NewRouter()
	RegisterServiceReadRoutes(router, servers, slog.New(slog.DiscardHandler))
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	return recorder
}

// TestServiceReads_NameAnAbsentService wants 503, the reason and the service
// from each read whose service the node does not have.
func TestServiceReads_NameAnAbsentService(t *testing.T) {
	for path, service := range map[string]string{
		"/api/v1/eab/credentials": "eab",
		"/api/v1/gateway/status":  "gateway",
		"/api/v1/idevid/info":     "idevid",
		"/api/v1/invitations":     "invitation",
		"/api/v1/overlay/status":  "overlay",
	} {
		t.Run(service, func(t *testing.T) {
			recorder := serviceRead(ServiceReadServers{}, path)
			if recorder.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503: %s", recorder.Code, recorder.Body)
			}
			var body ErrorResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Reason != "SERVICE_NOT_CONFIGURED" || body.Service != service {
				t.Errorf("body = %+v, want SERVICE_NOT_CONFIGURED for %q", body, service)
			}
		})
	}
}

// TestServiceReads_FillTheRequestFromTheQuery wants the web service's query
// names, with a status in its short or its full form, in the RPC's request.
func TestServiceReads_FillTheRequestFromTheQuery(t *testing.T) {
	want := &platformv1.ListInvitationsRequest{
		TenantId:     "t1",
		StatusFilter: platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
		EmailFilter:  "a@example.com",
		PendingOnly:  true,
		Pagination:   &platformv1.PaginationRequest{Page: 2, PageSize: 5},
	}
	for _, status := range []string{"pending", "INVITATION_STATUS_PENDING"} {
		stub := &invitationReadStub{}
		recorder := serviceRead(ServiceReadServers{Invitation: stub},
			"/api/v1/invitations?tenant_id=t1&email=a@example.com&pending_only=true&page=2&page_size=5&status="+status)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%s: %d %s", status, recorder.Code, recorder.Body)
		}
		if !proto.Equal(stub.asked, want) {
			t.Errorf("status=%s: request = %v, want %v", status, stub.asked, want)
		}
	}
}

// TestServiceReads_RefuseAnUnknownQueryName wants 400, and no call, for a
// query name that fills no field.
func TestServiceReads_RefuseAnUnknownQueryName(t *testing.T) {
	stub := &invitationReadStub{}
	recorder := serviceRead(ServiceReadServers{Invitation: stub}, "/api/v1/invitations?tenant=t1")
	if recorder.Code != http.StatusBadRequest || stub.asked != nil {
		t.Errorf("status = %d, request = %v; want 400 and no call", recorder.Code, stub.asked)
	}
}
