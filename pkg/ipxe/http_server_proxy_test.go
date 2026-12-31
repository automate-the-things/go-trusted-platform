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

package ipxe

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
)

// The tests of this file check the proxy handler of the HTTP server and how URLs
// in kernel arguments are sent through it.

// TestHTTPServer_proxyArgsURLs_MultipleHTTPS tests proxying multiple HTTPS URLs.
func TestHTTPServer_proxyArgsURLs_MultipleHTTPS(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	args := "url1=https://example.com/file1 url2=https://test.com/file2 normal_arg=value"
	result := server.proxyArgsURLs(args)

	// Both HTTPS URLs should be proxied
	assert.Contains(t, result, "/proxy/https/example.com/file1")
	assert.Contains(t, result, "/proxy/https/test.com/file2")
	assert.Contains(t, result, "normal_arg=value")
}

// TestHTTPServer_proxyArgsURLs_NoHTTPS tests proxyArgsURLs when there are
// no HTTPS URLs in the arguments.
func TestHTTPServer_proxyArgsURLs_NoHTTPS(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.ExternalURL = "http://192.0.2.10:8080"
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// No HTTPS URLs
	args := "console=tty0 root=/dev/sda1 quiet"
	result := server.proxyArgsURLs(args)

	// Should be unchanged
	assert.Equal(t, args, result)
	assert.NotContains(t, result, "/proxy/")
}

// TestHTTPServer_handleProxy_ServerReturnsError tests error handling when copying
// the proxy response fails.
func TestHTTPServer_handleProxy_ServerReturnsError(t *testing.T) {
	// Create a test server that returns 500
	testServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("server error"))
	}))
	defer testServer.Close()

	// Trust the test server's self-signed cert via ProxyCACertPool. The
	// proxy enforces full TLS verification (no InsecureSkipVerify allowed),
	// so the test trust store mirrors how a production deployment would
	// inject its upstream CAs.
	cfg := DefaultServerConfig()
	pool := x509.NewCertPool()
	pool.AddCert(testServer.Certificate())
	cfg.ProxyCACertPool = pool
	cfg.proxyAllowPrivateDestinations = true
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// Extract host from test server URL
	testURL := testServer.URL[len("https://"):]

	req := httptest.NewRequest("GET", "/proxy/https/"+testURL, nil)
	w := httptest.NewRecorder()

	server.handleProxy(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 500 (proxied from upstream)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}

// TestHTTPServer_handleProxy_HTTPNotSupported tests proxy handler rejects HTTP protocol.
func TestHTTPServer_handleProxy_HTTPNotSupported(t *testing.T) {
	cfg := DefaultServerConfig()
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// Create a test server
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("http response"))
	}))
	defer testServer.Close()

	// Extract host from test server URL
	testURL := testServer.URL[len("http://"):]

	req := httptest.NewRequest("GET", "/proxy/http/"+testURL, nil)
	w := httptest.NewRecorder()

	server.handleProxy(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 400 Bad Request - only HTTPS is supported
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHTTPServer_handleProxy_MissingURL tests proxy handler with missing URL.
func TestHTTPServer_handleProxy_MissingURL(t *testing.T) {
	cfg := DefaultServerConfig()
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	req := httptest.NewRequest("GET", "/proxy/", nil)
	w := httptest.NewRecorder()

	server.handleProxy(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHTTPServer_handleProxy_InvalidURLFormat tests proxy handler with invalid URL format.
func TestHTTPServer_handleProxy_InvalidURLFormat(t *testing.T) {
	cfg := DefaultServerConfig()
	server := NewHTTPServer(cfg, logging.DefaultLogger())

	// Only scheme, no host/path
	req := httptest.NewRequest("GET", "/proxy/https", nil)
	w := httptest.NewRecorder()

	server.handleProxy(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	// Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}
