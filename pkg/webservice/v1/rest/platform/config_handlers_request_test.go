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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// errReader fails every Read so ValidateConfig hits its body-read error.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errStoreBroken{} }

func TestValidateConfig_UnreadableBodyIsBadRequest(t *testing.T) {
	h := newTestHandlers(t)
	rec := httptest.NewRecorder()
	h.ValidateConfig(rec, httptest.NewRequest(http.MethodPost, "/config/validate", errReader{}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestGetConfig_RedactFalseWithoutCapabilityStaysRedacted(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	viper.Set("ca.password", "hunter2")

	h := newTestHandlers(t)
	rec := httptest.NewRecorder()
	h.GetConfig(rec, httptest.NewRequest(http.MethodGet, "/config?redact=false", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Error("redact=false without the secrets capability leaked a secret")
	}
}
