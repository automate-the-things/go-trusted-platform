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

package rest

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestListInvitations_FiltersAreQueryParameters: the server reads the list
// filters from the query string, so each filter given must be sent there and
// one not given must not be sent.
func TestListInvitations_FiltersAreQueryParameters(t *testing.T) {
	tests := []struct {
		name string
		req  *platformv1.ListInvitationsRequest
		want url.Values
	}{
		{
			name: "every filter",
			req: &platformv1.ListInvitationsRequest{
				StatusFilter: platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
				EmailFilter:  "user+tag@example.com",
				PendingOnly:  true,
			},
			want: url.Values{
				"status":       {"INVITATION_STATUS_PENDING"},
				"email":        {"user+tag@example.com"},
				"pending_only": {"true"},
			},
		},
		{
			name: "one filter",
			req:  &platformv1.ListInvitationsRequest{EmailFilter: "user@example.com"},
			want: url.Values{"email": {"user@example.com"}},
		},
		{
			name: "no filter",
			req:  &platformv1.ListInvitationsRequest{},
			want: url.Values{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var method, path string
			var query url.Values
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				method, path, query = r.Method, r.URL.Path, r.URL.Query()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"payload":{}}`))
			})

			err := a.Connection().Invoke(context.Background(),
				platformv1.InvitationService_ListInvitations_FullMethodName,
				tt.req, &platformv1.ListInvitationsResponse{})
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}

			if method != http.MethodGet || path != "/api/v1/invitations" {
				t.Errorf("request = %s %s, want GET /api/v1/invitations", method, path)
			}
			if !reflect.DeepEqual(query, tt.want) {
				t.Errorf("query = %v, want %v", query, tt.want)
			}
		})
	}
}
