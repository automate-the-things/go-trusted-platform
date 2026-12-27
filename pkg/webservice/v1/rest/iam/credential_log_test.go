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

package iam

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// TestAppSecretsNeverLogged: the client secret a rotate or a register
// returns reaches the caller, and the response writer's debug log never
// records it.
func TestAppSecretsNeverLogged(t *testing.T) {
	const secret = "rotated-secret-7f3a"
	iamClient := &mockIAMClient{
		rotateAppSecretFn: func(_ context.Context, _, clientID string) (*RotateSecretResponse, error) {
			return &RotateSecretResponse{ClientID: clientID, Name: "ci", ClientSecret: secret}, nil
		},
		registerAppFn: func(_ context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
			return &iamsdk.Application{ClientID: "client-abc", TenantID: tenantID, Name: req.Name, ClientSecret: secret}, nil
		},
	}

	cases := map[string]struct {
		req    *http.Request
		handle func(h *IAMHandlers) http.HandlerFunc
	}{
		"rotate": {
			req: createRequestWithVars(http.MethodPost, "/api/v1/iam/tenants/tenant-1/apps/client-abc/rotate", nil,
				map[string]string{"tenant": "tenant-1", "id": "client-abc"}),
			handle: func(h *IAMHandlers) http.HandlerFunc { return h.RotateAppSecret },
		},
		"register": {
			req: createRequestWithVars(http.MethodPost, "/api/v1/iam/tenants/tenant-1/apps",
				map[string]interface{}{"name": "ci"}, map[string]string{"tenant": "tenant-1"}),
			handle: func(h *IAMHandlers) http.HandlerFunc { return h.RegisterApp },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := logging.NewLogger(slog.LevelDebug, &logs)
			handlers := NewIAMHandlers(logger, iamClient, &mockPEPClient{}, response.NewResponseWriter(logger, nil))
			rec := httptest.NewRecorder()

			tc.handle(handlers)(rec, tc.req)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), secret)
			assert.NotContains(t, logs.String(), secret)
		})
	}
}
