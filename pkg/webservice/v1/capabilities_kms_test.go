// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// A server with only the key-management client configured answers 503 on
// Hash, Random and the data-key operations, so the capability listing
// reports those disabled under the missing client and keeps the key routes
// enabled (#2849 Codex P1).
func TestCapabilities_KMSPartiallyConfiguredListsOnlyWhatItServes(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		tenantID:     "system",
		kmsKeyMgmt:   &stubKMSClient{},
	})
	caps := getCapabilities(t, router)

	for _, op := range []string{
		"POST /api/v1/kms/hash",
		"POST /api/v1/kms/random",
		"POST /api/v1/kms/data-keys",
		"POST /api/v1/kms/data-keys/wrapped",
		"POST /api/v1/kms/hmac/{name}",
		"POST /api/v1/kms/encrypt/{name}",
		"POST /api/v1/kms/rewrap",
		"POST /api/v1/kms/batch-encrypt",
		"POST /api/v1/kms/batch-decrypt",
	} {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled without a crypto client", op)
		require.Equal(t, CapabilityReasonNotConfigured+"kms-crypto", c.Reason, op)
	}
	for op, service := range map[string]string{
		"GET /api/v1/kms/deks":           "kms-dek",
		"GET /api/v1/kms/secrets/{name}": "kms-secrets",
	} {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled without its client", op)
		require.Equal(t, CapabilityReasonNotConfigured+service, c.Reason, op)
	}
	for _, op := range []string{
		"GET /api/v1/kms/keys",
		"POST /api/v1/kms/keys",
		"GET /api/v1/kms/backend/status",
	} {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Truef(t, c.Enabled, "%s must stay enabled with the key-management client set (%s)", op, c.Reason)
	}
}

// The system-tenant guard sits where the webservice mounts the KMS router:
// an admin of another tenant is refused before any KMS handler runs, and a
// system-tenant admin reaches it.
func TestKMSRoutes_MountGuardAdmitsOnlyTheSystemTenant(t *testing.T) {
	for _, tc := range []struct {
		tenant string
		want   int
	}{
		{"acme", http.StatusForbidden},
		{"system", http.StatusServiceUnavailable}, // no crypto client: the handler ran
	} {
		router := newGatedTestRouter(t, &testHandlerRegistry{
			tokenHandler: &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: tc.tenant},
			tenantID:     "system",
			kmsKeyMgmt:   &stubKMSClient{},
		})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/kms/random",
			strings.NewReader(`{"num_bytes":4}`)))
		require.Equalf(t, tc.want, rec.Code, "tenant %s: body %s", tc.tenant, rec.Body.String())
	}
}
