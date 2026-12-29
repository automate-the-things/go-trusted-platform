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
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestListInvitations_SendsTheRequestAsQuery wants the tenant and the page of
// a GET in its query, where the node reads them.
func TestListInvitations_SendsTheRequestAsQuery(t *testing.T) {
	var path string
	var query url.Values
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		path, query = r.URL.Path, r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	err := a.Connection().Invoke(context.Background(), platformv1.InvitationService_ListInvitations_FullMethodName,
		&platformv1.ListInvitationsRequest{TenantId: "t1", Pagination: &platformv1.PaginationRequest{Page: 2}},
		&platformv1.ListInvitationsResponse{})
	if err != nil {
		t.Fatal(err)
	}
	if path != "/api/v1/invitations" || query.Get("tenant_id") != "t1" || query.Get("page") != "2" {
		t.Errorf("asked %s?%s, want /api/v1/invitations with tenant_id=t1 and page=2", path, query.Encode())
	}
}
