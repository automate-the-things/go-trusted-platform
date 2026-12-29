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

package configfetch

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGet_HTTPSOriginOnly proves that nothing is sent to, or accepted from, a
// peer that is not the configured https origin.
func TestGet_HTTPSOriginOnly(t *testing.T) {
	const delivered = `{"serialNumber":"CFG-1","config":{}}`
	var strayCalls atomic.Int32
	stray := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		strayCalls.Add(1)
		_, _ = w.Write([]byte(delivered))
	})
	plain := httptest.NewServer(stray)
	defer plain.Close()
	// The client trusts this server's certificate: the origin alone refuses it.
	other := httptest.NewTLSServer(stray)
	defer other.Close()

	for name, serverURL := range map[string]string{
		"plaintext URL": plain.URL,
		"no scheme":     strings.TrimPrefix(plain.URL, "http:"),
		"no host":       "https://",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Get(context.Background(), other.Client(), serverURL)
			require.ErrorIs(t, err, ErrOrigin)
		})
	}

	redirecting := func(target string) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				_, _ = w.Write([]byte(delivered))
				return
			}
			http.Redirect(w, r, target, http.StatusFound)
		}))
		t.Cleanup(server.Close)
		return server
	}
	for name, target := range map[string]string{
		"redirect to plaintext":          plain.URL,
		"redirect to another https port": other.URL,
	} {
		t.Run(name, func(t *testing.T) {
			server := redirecting(target)
			_, _, err := Get(context.Background(), server.Client(), server.URL)
			require.ErrorIs(t, err, ErrOrigin)
		})
	}
	assert.Zero(t, strayCalls.Load(), "no request reaches another origin")

	t.Run("redirect within the origin", func(t *testing.T) {
		server := redirecting("/moved")
		status, body, err := Get(context.Background(), server.Client(), server.URL+"/")
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, delivered, string(body))
	})
	t.Run("redirect loop", func(t *testing.T) {
		server := redirecting(Path)
		_, _, err := Get(context.Background(), server.Client(), server.URL)
		require.ErrorIs(t, err, ErrConnection)
	})
	t.Run("unparsable URL", func(t *testing.T) {
		_, _, err := Get(context.Background(), other.Client(), "https://cp.example:port")
		require.ErrorIs(t, err, ErrRequest)
	})
}

func TestSameHTTPSOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://cp.example", "https://CP.example:443/x", true},
		{"https://cp.example:8443", "https://cp.example:8443", true},
		{"https://cp.example", "https://cp.example:8443", false},
		{"https://cp.example", "https://cp.example.evil", false},
		{"https://cp.example", "http://cp.example:443", false},
		// EqualFold calls the final and the medial sigma equal; IDNA gives
		// them two ASCII names.
		{"https://βόλος.example", "https://βόλοσ.example", false},
		{"https://βόλος.example", "https://ΒΌΛΟς.example:443/x", true},
		{"https://βόλος.example", "https://xn--nxasmm1c.example", true},
		{"https://βόλος.example", "https://xn--nxasmq6b.example", false},
		{"https://bücher.example", "https://BÜCHER.example", true},
		{"https://bücher.example", "https://XN--bcher-kva.example", true},
		// A joiner outside its context has no ASCII form, on either side.
		{"https://a\u200db.example", "https://a\u200db.example", false},
		{"https://[2001:DB8::1]", "https://[2001:db8::1]:443", true},
		{"https://cp_1.example", "https://CP_1.example", true},
	} {
		a, err := url.Parse(tc.a)
		require.NoError(t, err)
		b, err := url.Parse(tc.b)
		require.NoError(t, err)
		assert.Equal(t, tc.want, sameHTTPSOrigin(a, b), "%s and %s", tc.a, tc.b)
	}
}

// TestGet_Bounded proves the response limit at its edge. The padding is valid
// JSON, so only the bound can refuse it.
func TestGet_Bounded(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status, size int
		want         error
	}{
		{"at the limit", http.StatusOK, MaxResponse, nil},
		{"above the limit", http.StatusOK, MaxResponse + 1, ErrTooLarge},
		{"a refusal is cut", http.StatusForbidden, MaxResponse + 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(append([]byte("{}"), bytes.Repeat([]byte(" "), tc.size-2)...))
			}))
			defer server.Close()
			status, body, err := Get(context.Background(), server.Client(), server.URL)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.Nil(t, body)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.status, status)
			assert.Len(t, body, MaxResponse)
		})
	}
}

// TestGet_RefusalWithAnOpenBody proves that a refusal does not wait for its
// body: the server sends the headers and keeps the response open, and the
// status is there within the second Get gives that body, counted from the
// moment the headers left the server.
func TestGet_RefusalWithAnOpenBody(t *testing.T) {
	for name, text := range map[string]string{"no text": "", "a part of the text": `{"error":"no profile`} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			flushed := make(chan time.Time, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(text))
				_ = http.NewResponseController(w).Flush()
				flushed <- time.Now()
				<-release
			}))
			defer server.Close()
			defer close(release)

			const (
				budget     = time.Second
				scheduling = 500 * time.Millisecond
			)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			status, body, err := Get(ctx, server.Client(), server.URL)
			require.NoError(t, err)
			assert.Equal(t, http.StatusNotFound, status)
			assert.Equal(t, text, string(body))
			assert.Less(t, time.Since(<-flushed), budget+scheduling)
		})
	}
}
