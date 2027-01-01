package kms

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// covRoute is one handler invocation, used by the tables that cover the same
// failure for every route.
type covRoute struct {
	name   string
	call   func(h *Handlers) http.HandlerFunc
	method string
	target string
	body   string
	vars   map[string]string
}

func covRoutes() []covRoute {
	return []covRoute{
		{"ImportKey", func(h *Handlers) http.HandlerFunc { return h.ImportKey }, http.MethodPost, "/keys/import", `{"algorithm":"AES-256-GCM"}`, nil},
		{"ListKeys", func(h *Handlers) http.HandlerFunc { return h.ListKeys }, http.MethodGet, "/keys", "", nil},
		{"GetKey", func(h *Handlers) http.HandlerFunc { return h.GetKey }, http.MethodGet, "/keys/key-1", "", nameVars},
		{"DeleteKey", func(h *Handlers) http.HandlerFunc { return h.DeleteKey }, http.MethodDelete, "/keys/key-1", "", nameVars},
		{"UpdateKeyStatus", func(h *Handlers) http.HandlerFunc { return h.UpdateKeyStatus }, http.MethodPut, "/keys/key-1/status", `{"status":"disabled"}`, nameVars},
		{"ListKeyVersions", func(h *Handlers) http.HandlerFunc { return h.ListKeyVersions }, http.MethodGet, "/keys/key-1/versions", "", nameVars},
		{"Verify", func(h *Handlers) http.HandlerFunc { return h.Verify }, http.MethodPost, "/keys/key-1/verify", `{}`, nameVars},
		{"HMAC", func(h *Handlers) http.HandlerFunc { return h.HMAC }, http.MethodPost, "/keys/key-1/hmac", `{}`, nameVars},
		{"VerifyHMAC", func(h *Handlers) http.HandlerFunc { return h.VerifyHMAC }, http.MethodPost, "/keys/key-1/hmac/verify", `{}`, nameVars},
		{"Hash", func(h *Handlers) http.HandlerFunc { return h.Hash }, http.MethodPost, "/hash", `{}`, nil},
		{"GenerateRandom", func(h *Handlers) http.HandlerFunc { return h.GenerateRandom }, http.MethodPost, "/random", `{"num_bytes":8}`, nil},
		{"CreateDEK", func(h *Handlers) http.HandlerFunc { return h.CreateDEK }, http.MethodPost, "/deks", `{"path":"app/db"}`, nil},
		{"ListDEKs", func(h *Handlers) http.HandlerFunc { return h.ListDEKs }, http.MethodGet, "/deks", "", nil},
		{"GetDEK", func(h *Handlers) http.HandlerFunc { return h.GetDEK }, http.MethodGet, "/deks/app/db", "", dekVars},
		{"DeleteDEK", func(h *Handlers) http.HandlerFunc { return h.DeleteDEK }, http.MethodDelete, "/deks/app/db", "", dekVars},
		{"RotateDEK", func(h *Handlers) http.HandlerFunc { return h.RotateDEK }, http.MethodPost, "/deks/app/db/rotate", "", dekVars},
		{"GetDEKStatus", func(h *Handlers) http.HandlerFunc { return h.GetDEKStatus }, http.MethodGet, "/deks/app/db/status", "", dekVars},
		{"StoreSecret", func(h *Handlers) http.HandlerFunc { return h.StoreSecret }, http.MethodPost, "/secrets", `{"path":"s"}`, nil},
		{"ListSecrets", func(h *Handlers) http.HandlerFunc { return h.ListSecrets }, http.MethodGet, "/secrets", "", nil},
		{"DeleteSecret", func(h *Handlers) http.HandlerFunc { return h.DeleteSecret }, http.MethodDelete, "/secrets/s", "", nameVars},
		{"RollbackSecret", func(h *Handlers) http.HandlerFunc { return h.RollbackSecret }, http.MethodPost, "/secrets/s/rollback", `{"version":1}`, nameVars},
		{"UpdateSecretStatus", func(h *Handlers) http.HandlerFunc { return h.UpdateSecretStatus }, http.MethodPut, "/secrets/s/status", `{"enabled":true}`, nameVars},
		{"ListSecretVersions", func(h *Handlers) http.HandlerFunc { return h.ListSecretVersions }, http.MethodGet, "/secrets/s/versions", "", nameVars},
		{"GetSecretVersion", func(h *Handlers) http.HandlerFunc { return h.GetSecretVersion }, http.MethodGet, "/secrets/s/versions/1", "", map[string]string{"name": "s", "version": "1"}},
	}
}

// TestCoverage964_SDKErrorIsMappedOnEveryRoute checks that an SDK failure is
// surfaced through fail on every route rather than answered as a success.
func TestCoverage964_SDKErrorIsMappedOnEveryRoute(t *testing.T) {
	for _, rt := range covRoutes() {
		t.Run(rt.name, func(t *testing.T) {
			h := newCovFakes(covErr("resource not found")).handlers()
			w := covServe(rt.call(h), covRequest(rt.method, rt.target, rt.body, rt.vars))
			covStatus(t, w, http.StatusNotFound)
		})
	}
}

// TestCoverage964_MalformedJSONIsBadRequest checks that every route reading
// a body rejects malformed JSON before calling the SDK.
func TestCoverage964_MalformedJSONIsBadRequest(t *testing.T) {
	for _, rt := range covRoutes() {
		if rt.body == "" {
			continue
		}
		t.Run(rt.name, func(t *testing.T) {
			f := newCovFakes(nil)
			w := covServe(rt.call(f.handlers()), covRequest(rt.method, rt.target, "{", rt.vars))
			covStatus(t, w, http.StatusBadRequest)
			if f.kms.importReq != nil || f.kms.statusReq != nil || f.crypto.verify != nil ||
				f.crypto.hmac != nil || f.crypto.verifyMAC != nil || f.crypto.hash != nil ||
				f.crypto.random != nil || f.dek.createReq != nil || f.secrets.storeReq != nil ||
				f.secrets.rollbackReq != nil || f.secrets.statusReq != nil {
				t.Fatal("SDK was called with a malformed request body")
			}
		})
	}
}

// TestCoverage964_ValidationIsBadRequest covers the field checks each
// handler applies before calling the SDK.
func TestCoverage964_ValidationIsBadRequest(t *testing.T) {
	cases := []struct {
		name  string
		call  func(h *Handlers) http.HandlerFunc
		body  string
		vars  map[string]string
		field string
	}{
		{"ImportKey unknown algorithm", func(h *Handlers) http.HandlerFunc { return h.ImportKey }, `{"algorithm":"DES"}`, nil, "unknown kms algorithm"},
		{"ImportKey unknown usage", func(h *Handlers) http.HandlerFunc { return h.ImportKey }, `{"algorithm":"RSA-2048","usage":["mine"]}`, nil, "usage"},
		{"UpdateKeyStatus unknown status", func(h *Handlers) http.HandlerFunc { return h.UpdateKeyStatus }, `{"status":"asleep"}`, nameVars, "status"},
		{"GenerateRandom zero bytes", func(h *Handlers) http.HandlerFunc { return h.GenerateRandom }, `{"num_bytes":0}`, nil, "num_bytes"},
		{"CreateDEK missing path", func(h *Handlers) http.HandlerFunc { return h.CreateDEK }, `{"algorithm":"AES-256-GCM"}`, nil, "path"},
		{"StoreSecret missing path and name", func(h *Handlers) http.HandlerFunc { return h.StoreSecret }, `{"value":"aGk="}`, nil, "path"},
		{"RollbackSecret zero version", func(h *Handlers) http.HandlerFunc { return h.RollbackSecret }, `{"version":0}`, nameVars, "version"},
		{"GetSecretVersion non-integer", func(h *Handlers) http.HandlerFunc { return h.GetSecretVersion }, "", map[string]string{"name": "s", "version": "latest"}, "version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCovFakes(nil)
			w := covServe(tc.call(f.handlers()), covRequest(http.MethodPost, "/", tc.body, tc.vars))
			covStatus(t, w, http.StatusBadRequest)
			if !strings.Contains(w.Body.String(), tc.field) {
				t.Fatalf("body %s does not name %q", w.Body.String(), tc.field)
			}
			if f.kms.importReq != nil || f.kms.statusReq != nil || f.crypto.random != nil ||
				f.dek.createReq != nil || f.secrets.storeReq != nil || f.secrets.rollbackReq != nil ||
				f.secrets.versionReq != nil {
				t.Fatal("SDK was called with an invalid request")
			}
		})
	}
}

// TestCoverage964_FailMapsErrorTextToStatus covers every branch of fail.
func TestCoverage964_FailMapsErrorTextToStatus(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{covErr("key Not Found"), http.StatusNotFound},
		{covErr("no such key"), http.StatusNotFound},
		{covErr("invalid key id"), http.StatusBadRequest},
		{covErr("validation failed"), http.StatusBadRequest},
		{covErr("unauthenticated caller"), http.StatusUnauthorized},
		{covErr("unauthorized"), http.StatusUnauthorized},
		{covErr("permission denied"), http.StatusForbidden},
		{covErr("forbidden"), http.StatusForbidden},
		{covErr("backend offline"), http.StatusInternalServerError},
		{nil, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		name := "nil"
		if tc.err != nil {
			name = tc.err.Error()
		}
		t.Run(name, func(t *testing.T) {
			h := newCovFakes(nil).handlers()
			w := httptest.NewRecorder()
			h.fail(w, httptest.NewRequest(http.MethodGet, "/", nil), tc.err)
			covStatus(t, w, tc.want)
		})
	}
}
