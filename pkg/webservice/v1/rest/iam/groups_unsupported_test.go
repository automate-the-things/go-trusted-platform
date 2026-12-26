package iam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// TestGroupsNotSupported_AdapterAndRoutes pins the go-quicbaas v0.16.2 seam
// on REST: every adapter group call answers ErrGroupsNotSupported, and a
// group route answers 501 rather than an empty list or a fake success.
func TestGroupsNotSupported_AdapterAndRoutes(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	adapter := NewQuicBaaSIAMAdapter(client)

	calls := map[string]func() error{
		"CreateGroup": func() error {
			_, err := adapter.CreateGroup(ctx, supportTenant, &groupCreateSpec{})
			return err
		},
		"GetGroup": func() error { _, err := adapter.GetGroup(ctx, supportTenant, "ops"); return err },
		"ListGroups": func() error {
			_, err := adapter.ListGroups(ctx, supportTenant, &listGroupsRequest{})
			return err
		},
		"UpdateGroup": func() error {
			_, err := adapter.UpdateGroup(ctx, supportTenant, "ops", &groupUpdateSpec{})
			return err
		},
		"DeleteGroup":       func() error { return adapter.DeleteGroup(ctx, supportTenant, "ops") },
		"AddGroupMember":    func() error { return adapter.AddGroupMember(ctx, supportTenant, "ops", "alice") },
		"RemoveGroupMember": func() error { return adapter.RemoveGroupMember(ctx, supportTenant, "ops", "alice") },
		"ListGroupMembers": func() error {
			_, err := adapter.ListGroupMembers(ctx, supportTenant, "ops")
			return err
		},
	}
	for op, call := range calls {
		err := call()
		require.Error(t, err, op)
		assert.True(t, errors.Is(err, ErrGroupsNotSupported), "%s: %v", op, err)
	}

	r := &IAMRouter{handlers: NewIAMHandlers(logging.DefaultLogger(), adapter, &mockPEPClient{}, response.NewResponseWriter(logging.DefaultLogger(), nil)), authz: passAuthz()}
	router := mux.NewRouter()
	r.registerGroupRoutes(router)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/tenants/"+supportTenant+"/groups", nil)
		if method == http.MethodPost {
			req = httptest.NewRequest(method, "/tenants/"+supportTenant+"/groups", strings.NewReader(`{"name":"ops"}`))
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNotImplemented, rec.Code, "%s /groups: %s", method, rec.Body.String())
	}
}
