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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

func TestVTPMHandlers_TenantRefusalIsForbidden(t *testing.T) {
	refusals := map[string]error{
		"no tenant":               vtpm.ErrTenantRequired{},
		"another tenant's import": fmt.Errorf("import: %w", vtpm.ErrOtherTenantsPackage{}),
		"refused by the daemon":   status.Error(codes.PermissionDenied, "no tenant"),
	}
	for name, refusal := range refusals {
		t.Run(name, func(t *testing.T) {
			svc := newMockVTPMService()
			svc.getBundleErr = refusal
			_, router := setupVTPMTestHandler(svc)
			for _, path := range []string{"", "/path", "/tpm-socket", "/nvram", "/state"} {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vtpm/bundles/vm-a"+path, nil))
				assert.Equal(t, http.StatusForbidden, rec.Code, path)
			}
		})
	}
}

func TestVTPMHandlers_PathOfUnknownBundleNotFound(t *testing.T) {
	_, router := setupVTPMTestHandler(newMockVTPMService())
	for _, path := range []string{"/path", "/tpm-socket", "/nvram", "/state"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/vtpm/bundles/vm-a"+path, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
		assert.NotContains(t, rec.Body.String(), "/bundles/", path)
	}
}
