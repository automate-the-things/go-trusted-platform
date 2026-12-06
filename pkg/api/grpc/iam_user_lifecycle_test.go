package grpc

import (
	"context"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// iamUserLifecycleCases mirrors the REST encoder's rule (userToResponse in
// pkg/webservice/v1/rest/iam): a stored lifecycle is kept, and when only the
// status is stored the lifecycle is derived from it.
var iamUserLifecycleCases = []struct {
	name          string
	lifecycle     string
	status        string
	wantLifecycle string
	wantStatus    string
}{
	{name: "lifecycle and status", lifecycle: "locked", status: "active", wantLifecycle: "locked", wantStatus: "active"},
	{name: "status active", status: "active", wantLifecycle: "active", wantStatus: "active"},
	{name: "status suspended", status: "suspended", wantLifecycle: "suspended", wantStatus: "suspended"},
	{name: "pending verification", status: "pending_verification", wantLifecycle: "pending", wantStatus: "pending_verification"},
	{name: "deleted", status: "deleted", wantLifecycle: "deleting", wantStatus: "deleted"},
}

func TestIAMGRPCService_GetUser_CarriesLifecycleAndStatus(t *testing.T) {
	for _, tc := range iamUserLifecycleCases {
		t.Run(tc.name, func(t *testing.T) {
			service, mock := newTestIAMService()
			mock.getUserResp = &IAMUserResponse{
				ID: "user-123", TenantID: "tenant-1", Email: "test@example.com",
				Lifecycle: tc.lifecycle, Status: tc.status,
			}
			resp, err := service.GetUser(context.Background(), &platformv1.GetIAMUserRequest{
				TenantId: "tenant-1", UserId: "user-123",
			})
			if err != nil {
				t.Fatalf("GetUser failed: %v", err)
			}
			if got := resp.GetUser().GetLifecycle(); got != tc.wantLifecycle {
				t.Errorf("lifecycle = %q, want %q", got, tc.wantLifecycle)
			}
			if got := resp.GetUser().GetStatus(); got != tc.wantStatus {
				t.Errorf("status = %q, want %q", got, tc.wantStatus)
			}
		})
	}
}

func TestIAMGRPCService_ListUsers_CarriesLifecycleAndStatus(t *testing.T) {
	service, mock := newTestIAMService()
	users := make([]*IAMUserResponse, 0, len(iamUserLifecycleCases))
	for _, tc := range iamUserLifecycleCases {
		users = append(users, &IAMUserResponse{
			ID: tc.name, TenantID: "tenant-1", Lifecycle: tc.lifecycle, Status: tc.status,
		})
	}
	mock.listUsersResp = &IAMListUsersResponse{Users: users, Total: len(users)}

	resp, err := service.ListUsers(context.Background(), &platformv1.ListIAMUsersRequest{TenantId: "tenant-1"})
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(resp.GetUsers()) != len(iamUserLifecycleCases) {
		t.Fatalf("got %d users, want %d", len(resp.GetUsers()), len(iamUserLifecycleCases))
	}
	for i, tc := range iamUserLifecycleCases {
		u := resp.GetUsers()[i]
		if u.GetLifecycle() != tc.wantLifecycle || u.GetStatus() != tc.wantStatus {
			t.Errorf("%s: lifecycle/status = %q/%q, want %q/%q",
				tc.name, u.GetLifecycle(), u.GetStatus(), tc.wantLifecycle, tc.wantStatus)
		}
	}
}
