package device

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCRUDHandler_CreateProfile_EKFirstUse: the admin-gated create route
// carries ek_first_use onto the stored profile and echoes it back, so an
// admin can mark a profile whose node's first EK config delivery accepts.
func TestCRUDHandler_CreateProfile_EKFirstUse(t *testing.T) {
	handler, _, profileSvc := newTestHandler()

	body := `{"id": 79, "name": "first-use", "mac_address": "52:54:00:00:00:79", "ek_first_use": true}`
	req := httptest.NewRequest(http.MethodPost, "/device/profiles", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateProfile(w, req)

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotNil(t, profileSvc.profiles[79])
	assert.True(t, profileSvc.profiles[79].EKFirstUse)
	assert.Contains(t, w.Body.String(), `"ek_first_use":true`)
}

// TestCRUDHandler_CreateProfile_NoEKFirstUseByDefault: a profile created
// without the field is held to the required-EK default.
func TestCRUDHandler_CreateProfile_NoEKFirstUseByDefault(t *testing.T) {
	handler, _, profileSvc := newTestHandler()

	body := `{"id": 80, "name": "default", "mac_address": "52:54:00:00:00:80"}`
	req := httptest.NewRequest(http.MethodPost, "/device/profiles", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateProfile(w, req)

	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotNil(t, profileSvc.profiles[80])
	assert.False(t, profileSvc.profiles[80].EKFirstUse)
	assert.NotContains(t, w.Body.String(), "ek_first_use")
}
