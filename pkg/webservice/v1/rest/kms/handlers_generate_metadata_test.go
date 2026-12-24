package kms

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// assertGenerateRefused checks that a generate body carrying field is
// answered 400 naming it, never echoes secret, and makes no key.
func assertGenerateRefused(t *testing.T, body map[string]interface{}, field, secret string) {
	t.Helper()
	kms := &generatingKMS{}
	h := newParityTestHandlers(kms, nil)

	w := httptest.NewRecorder()
	h.GenerateKey(w, parityRequest(t, http.MethodPost, "/api/v1/kms/keys", "", body))

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), field) {
		t.Errorf("answer does not name %q: %s", field, w.Body.String())
	}
	if strings.Contains(w.Body.String(), secret) {
		t.Errorf("answer holds the value sent for %q: %s", field, w.Body.String())
	}
	if kms.req != nil {
		t.Fatalf("refused request reached the KMS service: %+v", kms.req)
	}
}

func TestGenerateKey_DescriptionRefused(t *testing.T) {
	assertGenerateRefused(t, map[string]interface{}{
		"name": "kek", "algorithm": "AES-256-GCM", "description": "desc-value-7f3a",
	}, "description", "desc-value-7f3a")
}

func TestGenerateKey_TagsRefused(t *testing.T) {
	assertGenerateRefused(t, map[string]interface{}{
		"name": "kek", "algorithm": "AES-256-GCM", "tags": map[string]string{"tag-key-9b1c": "tag-value-9b1c"},
	}, "tags", "9b1c")
}

func TestGenerateKey_OwnerRefused(t *testing.T) {
	assertGenerateRefused(t, map[string]interface{}{
		"name": "kek", "algorithm": "AES-256-GCM", "owner": "owner-value-4d2e",
	}, "owner", "owner-value-4d2e")
}

// TestGenerateKey_WithoutMetadataStillGenerates: a body without the three
// fields, or with them empty, generates as before in both accepted shapes.
func TestGenerateKey_WithoutMetadataStillGenerates(t *testing.T) {
	cases := map[string]map[string]interface{}{
		"Flat": {"name": "kek", "algorithm": "AES-256-GCM", "usage": []string{"ENCRYPT"}},
		"Nested": {"name": "kek", "keySpec": map[string]interface{}{
			"algorithm": "AES_256", "usage": []string{"ENCRYPT"}}},
		"EmptyFields": {"name": "kek", "algorithm": "AES-256-GCM",
			"description": "", "tags": map[string]string{}, "owner": ""},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			kms := &generatingKMS{}
			h := newParityTestHandlers(kms, nil)

			w := httptest.NewRecorder()
			h.GenerateKey(w, parityRequest(t, http.MethodPost, "/api/v1/kms/keys", "", body))

			if w.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (body: %s)", w.Code, w.Body.String())
			}
			if kms.req == nil || kms.req.Name != "kek" {
				t.Fatalf("service request = %+v, want key kek", kms.req)
			}
		})
	}
}
