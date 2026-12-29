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
	"net/http"
	"net/url"
	"reflect"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The page and every filter of the request travel in the query: a GET has no
// body for the server to read them from.
func TestListCertificates_PageAndFiltersTravelInTheQuery(t *testing.T) {
	tests := map[string]struct {
		req  *platformv1.ListCertificatesRequest
		want url.Values
	}{
		"all": {
			req: &platformv1.ListCertificatesRequest{
				Pagination:   &platformv1.PaginationRequest{Page: 2, PageSize: 50},
				StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED,
				TypeFilter:   platformv1.CertificateType_CERTIFICATE_TYPE_SERVER,
				IssuerFilter: "Root & Co",
				Selector: &platformv1.LabelSelector{
					MatchLabels: map[string]string{"env": "prod"},
				},
			},
			want: url.Values{
				"page": {"2"}, "page_size": {"50"},
				"status_filter": {"CERTIFICATE_STATUS_REVOKED"},
				"type_filter":   {"CERTIFICATE_TYPE_SERVER"},
				"issuer_filter": {"Root & Co"},
				"selector":      {"env=prod"},
			},
		},
		"none": {req: &platformv1.ListCertificatesRequest{}, want: url.Values{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var method, path string
			var got url.Values
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				method, path, got = r.Method, r.URL.Path, r.URL.Query()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true,"payload":{"pagination":{"page":2,"totalItems":"120"}}}`))
			})
			var resp platformv1.ListCertificatesResponse
			err := a.Connection().Invoke(context.Background(),
				platformv1.CAService_ListCertificates_FullMethodName, tc.req, &resp)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if method != http.MethodGet || path != "/api/v1/ca/certificates" {
				t.Errorf("sent %s %s", method, path)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("query = %v, want %v", got, tc.want)
			}
			if resp.GetPagination().GetPage() != 2 || resp.GetPagination().GetTotalItems() != 120 {
				t.Errorf("pagination = %v, want page 2 of 120 items", resp.GetPagination())
			}
		})
	}
}
