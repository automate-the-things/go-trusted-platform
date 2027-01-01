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

package vtpm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

func TestHandlers_TenantErrors(t *testing.T) {
	tests := map[string]struct {
		err  error
		want int
	}{
		"no tenant":               {vtpm.ErrTenantRequired{}, http.StatusForbidden},
		"another tenant's import": {fmt.Errorf("import: %w", vtpm.ErrOtherTenantsPackage{}), http.StatusForbidden},
		"refused by the daemon":   {status.Error(codes.PermissionDenied, "no tenant"), http.StatusForbidden},
		"unknown bundle":          {vtpm.ErrBundleNotFound{ID: "vm-a"}, http.StatusNotFound},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			service := &mockVTPMService{getBundleFn: func(context.Context, string) (*vtpm.Bundle, error) {
				return nil, tt.err
			}}
			handlers, writer := newTestHandlers(service)
			for verb, handle := range map[string]http.HandlerFunc{
				"get":    handlers.GetBundle,
				"path":   handlers.GetBundlePath,
				"socket": handlers.GetTPMSocketPath,
				"nvram":  handlers.GetNVRAMPath,
				"state":  handlers.GetVTPMState,
			} {
				rec := httptest.NewRecorder()
				handle(rec, createRequestWithVars(http.MethodGet, "/", nil, map[string]string{"id": "vm-a"}))
				assert.Equal(t, tt.want, writer.lastStatus, verb)
				assert.Equal(t, tt.want, rec.Code, verb)
			}
		})
	}
}
