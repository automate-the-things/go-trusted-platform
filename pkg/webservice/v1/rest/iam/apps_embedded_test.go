//go:build raft

package iam_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// go-quicbaas v0.16.2 refuses a system-bound caller acting for another
// tenant on the IAM app routes. The REST handler registers an app for the
// tenant the route names, so it must act for that tenant: 200, never the
// 500 "FORBIDDEN: quicbaas.IAM.App/Register: tenantctx: ..." the e2e
// console saw.
func TestEmbeddedRegisterAppActsForTheRouteTenant(t *testing.T) {
	const tenantID = "6f0c1d9e-3b2a-4c55-9e7d-0a1b2c3d4e5f"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), adapter, nil, response.NewResponseWriter(logging.DefaultLogger(), nil))

	body := `{"name":"port-app","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/iam/tenants/"+tenantID+"/apps", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req = mux.SetURLVars(req, map[string]string{"tenant": tenantID})
	rec := httptest.NewRecorder()

	handlers.RegisterApp(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 registering an app for tenant %s, got %d: %s", tenantID, rec.Code, rec.Body.String())
	}

	// The registered app is listed, read and deleted for the same tenant.
	ctx := context.Background()
	list, err := adapter.ListApps(ctx, tenantID, 50, 0)
	if err != nil {
		t.Fatalf("ListApps: %v", err)
	}
	if len(list.Apps) != 1 {
		t.Fatalf("expected the one registered app, got %d", len(list.Apps))
	}
	clientID := list.Apps[0].ClientID
	if _, err := adapter.GetApp(ctx, tenantID, clientID); err != nil {
		t.Fatalf("GetApp: %v", err)
	}
	if err := adapter.DeleteApp(ctx, tenantID, clientID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
}

// A caller already bound to another tenant is not lifted into the route's
// tenant: the SDK still refuses it.
func TestEmbeddedRegisterAppForAnotherBoundTenantIsForbidden(t *testing.T) {
	const tenantID = "0d1e2f3a-4b5c-4d6e-8f70-112233445566"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	ctx := tenantctx.WithTenant(context.Background(), "some-other-tenant")
	_, err := adapter.RegisterApp(ctx, tenantID, &iamsdk.RegisterAppRequest{Name: "intruder"})
	if err == nil {
		t.Fatal("expected a caller of another tenant to be refused")
	}
}
