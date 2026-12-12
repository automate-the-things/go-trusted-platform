package rest

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// importKeyThroughRedirect sends an ImportKey carrying key material to
// https://kms.invalid, whose import route answers 307 to location, and
// reports whether any request reached another origin.
func importKeyThroughRedirect(t *testing.T, location string) (leaked bool, err error) {
	t.Helper()
	rt := handlerTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme != "https" || r.URL.Host != "kms.invalid" {
			leaked = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"payload":{}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/import") {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"payload":{}}`))
	})}
	a, aerr := NewWithRoundTripper("https://kms.invalid", rt, "tok")
	require.NoError(t, aerr)
	err = a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_ImportKey_FullMethodName,
		&platformv1.ImportKeyRequest{Name: "k", KeyMaterial: []byte("secret-key-bytes")},
		&platformv1.ImportKeyResponse{})
	return leaked, err
}

// A 307 or 308 replays the POST body: a redirect to another origin or to
// plaintext HTTP would carry the key material there, so it is refused.
func TestREST_RedirectRefusedAcrossOrigins(t *testing.T) {
	for name, loc := range map[string]string{
		"other host": "https://evil.invalid/api/v1/kms/keys/import",
		"other port": "https://kms.invalid:8443/api/v1/kms/keys/import",
		"downgrade":  "http://kms.invalid/api/v1/kms/keys/import",
	} {
		t.Run(name, func(t *testing.T) {
			leaked, err := importKeyThroughRedirect(t, loc)
			assert.False(t, leaked, "the key material must not reach %s", loc)
			assert.Error(t, err)
		})
	}
}

// A redirect within the configured origin is still followed.
func TestREST_RedirectFollowedWithinOrigin(t *testing.T) {
	leaked, err := importKeyThroughRedirect(t, "https://kms.invalid/api/v1/kms/keys/moved")
	assert.False(t, leaked)
	assert.NoError(t, err)
}

// An implicit default port and the explicit one name the same origin: the
// guard follows such a redirect and still refuses another port or host.
func TestREST_RedirectDefaultPortIsSameOrigin(t *testing.T) {
	req := func(raw string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	cases := []struct {
		from, to string
		same     bool
	}{
		{"https://kms.invalid/a", "https://kms.invalid:443/b", true},
		{"https://kms.invalid:443/a", "https://KMS.invalid/b", true},
		{"http://kms.invalid/a", "http://kms.invalid:80/b", true},
		{"https://kms.invalid/a", "https://kms.invalid:8443/b", false},
		{"https://kms.invalid/a", "http://kms.invalid/b", false},
		{"https://kms.invalid/a", "https://other.invalid:443/b", false},
	}
	for _, c := range cases {
		err := sameOriginRedirect(req(c.to), []*http.Request{req(c.from)})
		if c.same {
			assert.NoError(t, err, "%s -> %s", c.from, c.to)
		} else {
			assert.ErrorAs(t, err, new(ErrRedirectLeavesOrigin), "%s -> %s", c.from, c.to)
		}
	}
}

// No transport honours deletion protection at import (the platform KMS
// backend drops it on gRPC too), so the REST refusal must not send the
// operator to gRPC for it.
func TestREST_ImportKeyDeletionProtectionNamesTheLimitation(t *testing.T) {
	_, err := encodeKMSImportKey(&platformv1.ImportKeyRequest{
		Name:    "k",
		KeySpec: &platformv1.KMSKeySpec{DeletionProtection: true},
	})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "gRPC")
	for _, spec := range []*platformv1.KMSKeySpec{{Exportable: true}, {KeySize: 2048}} {
		_, err := encodeKMSImportKey(&platformv1.ImportKeyRequest{Name: "k", KeySpec: spec})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "gRPC")
	}
}
