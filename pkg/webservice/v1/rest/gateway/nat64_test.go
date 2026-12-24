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
	"net/http"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestNAT64Router_Status(t *testing.T) {
	reconciled := time.Date(2026, 12, 2, 9, 30, 0, 0, time.UTC)
	svc := &mockLBGatewayService{
		nat64Func: func(context.Context, *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error) {
			return &platformv1.GetNAT64StatusResponse{Status: &platformv1.NAT64Status{
				Active:          true,
				InstancePresent: true,
				Prefix:          "64:ff9b::/96",
				Instance:        "gtp-nat64",
				Sessions:        12,
				Pool4Used:       5,
				ModuleVersion:   "4.1.13",
				FlowCount:       9,
				LastReconcile:   timestamppb.New(reconciled),
				LastError:       "instance flapped",
			}}, nil
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/nat64/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var st rest.NAT64StatusResponse
	if err := json.Unmarshal(decodeIPAMEnvelope(t, rec).Payload, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	want := rest.NAT64StatusResponse{
		Active:          true,
		InstancePresent: true,
		Prefix:          "64:ff9b::/96",
		Instance:        "gtp-nat64",
		Sessions:        12,
		Pool4Used:       5,
		ModuleVersion:   "4.1.13",
		FlowCount:       9,
		LastReconcile:   reconciled,
		LastError:       "instance flapped",
	}
	if st.Timestamp.IsZero() {
		t.Fatal("timestamp not set")
	}
	st.Timestamp = time.Time{}
	if !st.LastReconcile.Equal(want.LastReconcile) {
		t.Fatalf("last_reconcile = %v, want %v", st.LastReconcile, want.LastReconcile)
	}
	st.LastReconcile = want.LastReconcile
	if st != want {
		t.Fatalf("status = %+v, want %+v", st, want)
	}
}

func TestNAT64Router_NotConfigured(t *testing.T) {
	svc := &mockLBGatewayService{
		nat64Func: func(context.Context, *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error) {
			return nil, status.Error(codes.Unavailable, "NAT64 not configured")
		},
	}
	rec := serveGateway(t, newGatewayStatusTestRouter(t, svc, admitAll), http.MethodGet, "/sdn/gateway/nat64/status", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
}
