package webauthn

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDecodeXUserIDHeader_Malformed: a header that is not base64url, or
// that decodes to a non-numeric value, is rejected with no user ID.
func TestDecodeXUserIDHeader_Malformed(t *testing.T) {
	tests := []struct {
		name   string
		header string
		target error
	}{
		{name: "not base64url", header: "!!!not-base64!!!"},
		{name: "decodes to non-numeric", header: base64.RawURLEncoding.EncodeToString([]byte("abc")), target: strconv.ErrSyntax},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-User-Id", tc.header)
			id, err := decodeXUserIDHeader(req)
			require.Error(t, err)
			assert.Zero(t, id)
			if tc.target != nil {
				assert.ErrorIs(t, err, tc.target)
			}
			assert.NotErrorIs(t, err, ErrInvalidUserIDHeader)
		})
	}
}
