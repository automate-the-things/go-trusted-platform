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

package platform

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// filteringServices is a ServicesManager holding registered services that
// applies a ListServicesRequest's filter as the daemon's ListServices does,
// and records the last request.
type filteringServices struct {
	services []*platformv1.ServiceInfo
	asked    *platformv1.ListServicesRequest
	// listErr, when set, is what ListServices answers.
	listErr error
}

func (f *filteringServices) ListServices(_ context.Context, req *platformv1.ListServicesRequest) (*platformv1.ListServicesResponse, error) {
	f.asked = req
	if f.listErr != nil {
		return nil, f.listErr
	}
	in := func(t platformv1.ServiceType, st platformv1.ServiceStatus) bool {
		typeOK, statusOK := len(req.GetTypes()) == 0, len(req.GetStatuses()) == 0
		for _, want := range req.GetTypes() {
			typeOK = typeOK || want == t
		}
		for _, want := range req.GetStatuses() {
			statusOK = statusOK || want == st
		}
		return typeOK && statusOK
	}
	out := &platformv1.ListServicesResponse{}
	for _, svc := range f.services {
		if in(svc.GetType(), svc.GetStatus()) {
			out.Services = append(out.Services, svc)
		}
	}
	return out, nil
}

func (f *filteringServices) GetServiceStatus(context.Context, *platformv1.GetServiceStatusRequest) (*platformv1.GetServiceStatusResponse, error) {
	return nil, errStoreBroken{}
}

// tpmRunningDNSStopped is a manager with two registered types: tpm running
// and dns stopped.
func tpmRunningDNSStopped() *filteringServices {
	return &filteringServices{services: []*platformv1.ServiceInfo{
		{Type: platformv1.ServiceType_SERVICE_TYPE_TPM, Name: "tpm", Status: platformv1.ServiceStatus_SERVICE_STATUS_RUNNING},
		{Type: platformv1.ServiceType_SERVICE_TYPE_DNS, Name: "dns", Status: platformv1.ServiceStatus_SERVICE_STATUS_STOPPED},
	}}
}

// TestListServices_PassesTheFilter requires /api/v1/platform/services to
// pass its types and statuses filter to the manager, so ?types=tpm lists
// only tpm (#3463).
func TestListServices_PassesTheFilter(t *testing.T) {
	cases := []struct {
		query string
		want  string
	}{
		{"", "dns,tpm"},
		{"?types=tpm", "tpm"},
		{"?types=tpm,dns", "dns,tpm"},
		{"?types=tpm&types=dns&statuses=stopped", "dns"},
		{"?statuses=running", "tpm"},
		{"?types=sdn", ""},
	}
	for _, tc := range cases {
		t.Run(tc.query, func(t *testing.T) {
			pr, root := newMountedRouter(t)
			pr.SetServicesManager(tpmRunningDNSStopped())
			rec := serve(root, http.MethodGet, "/api/v1/platform/services"+tc.query, "", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
			}
			var got ServicesListResponse
			payloadOf(t, rec, &got)
			names := make([]string, 0, len(got.Services))
			for _, svc := range got.Services {
				names = append(names, svc.Name)
			}
			sort.Strings(names)
			if strings.Join(names, ",") != tc.want || got.Count != len(names) {
				t.Fatalf("list %s = %v (count %d), want [%s]", tc.query, names, got.Count, tc.want)
			}
		})
	}
}

// TestListServices_RefusesABadFilter requires a filter value that names no
// service type or status, and a query that does not parse, to be 400
// without asking the manager, rather than listing every service (#3463).
func TestListServices_RefusesABadFilter(t *testing.T) {
	for _, query := range []string{"?types=ghost", "?types=", "?statuses=sleeping", "?types=tpm,", "?types=%ZZ"} {
		t.Run(query, func(t *testing.T) {
			mgr := tpmRunningDNSStopped()
			pr, root := newMountedRouter(t)
			pr.SetServicesManager(mgr)
			rec := serve(root, http.MethodGet, "/api/v1/platform/services"+query, "", nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d (body %s), want 400", rec.Code, rec.Body.String())
			}
			if mgr.asked != nil {
				t.Fatalf("manager asked %v, want no request", mgr.asked)
			}
		})
	}
}

// TestListServices_ManagerInvalidArgumentIsBadRequest requires a filter the
// route parses but the manager refuses as InvalidArgument to be 400, after
// the manager received it (#3577).
func TestListServices_ManagerInvalidArgumentIsBadRequest(t *testing.T) {
	mgr := tpmRunningDNSStopped()
	mgr.listErr = status.Error(codes.InvalidArgument, "type filter value names no daemon service type")
	pr, root := newMountedRouter(t)
	pr.SetServicesManager(mgr)
	rec := serve(root, http.MethodGet, "/api/v1/platform/services?types=tpm&statuses=running", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d (body %s), want 400", rec.Code, rec.Body.String())
	}
	want := &platformv1.ListServicesRequest{
		Types:    []platformv1.ServiceType{platformv1.ServiceType_SERVICE_TYPE_TPM},
		Statuses: []platformv1.ServiceStatus{platformv1.ServiceStatus_SERVICE_STATUS_RUNNING},
	}
	if !proto.Equal(mgr.asked, want) {
		t.Fatalf("manager asked %v, want %v", mgr.asked, want)
	}
}
