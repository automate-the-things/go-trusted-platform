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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestAppServiceError_NamesOnlyAnAbsentService wants the reason and the
// service in the body when the service is not configured on the node, and
// neither when it is down.
func TestAppServiceError_NamesOnlyAnAbsentService(t *testing.T) {
	absent, err := status.New(codes.Unavailable, "cache is not served").WithDetails(&errdetails.ErrorInfo{
		Reason:   "SERVICE_NOT_CONFIGURED",
		Domain:   "go-trusted-platform",
		Metadata: map[string]string{"service": "cache"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		err             error
		reason, service string
	}{
		"absent backend": {absent.Err(), "SERVICE_NOT_CONFIGURED", "cache"},
		"no server":      {ErrAppServiceUnavailable{Service: "scheduler"}, "SERVICE_NOT_CONFIGURED", "scheduler"},
		"down":           {status.Error(codes.Unavailable, "connection refused"), "", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			h := &AppServiceHandlers{logger: slog.New(slog.DiscardHandler)}
			h.writeError(recorder, http.StatusServiceUnavailable, tt.err)
			var body ErrorResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Reason != tt.reason || body.Service != tt.service || body.Error != tt.err.Error() {
				t.Errorf("body = %+v, want reason %q for %q", body, tt.reason, tt.service)
			}
		})
	}
}
