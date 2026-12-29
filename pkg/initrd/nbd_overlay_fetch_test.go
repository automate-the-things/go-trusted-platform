package initrd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/internal/configfetch"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

var _ DeviceConfigFetcher = (*HTTPDeviceConfigFetcher)(nil)

// testIDevID issues a client certificate (the IDevID enroll-01 returned)
// from a fresh CA, and returns the CA pool the server trusts.
func testIDevID(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test idevid ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "node-7"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return cert, key, pool
}

type configServer struct {
	srv  *httptest.Server
	peer *x509.Certificate
	// requests is every request the server received, whatever its route.
	requests []recordedRequest
	response any
}

type recordedRequest struct {
	method, target, body string
	header               http.Header
}

// newConfigServer serves the device configuration route over TLS that
// requires a client certificate from clientCAs, in the wire form the real
// handler writes.
func newConfigServer(t *testing.T, clientCAs *x509.CertPool) *configServer {
	t.Helper()
	cs := &configServer{}
	cs.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cs.requests = append(cs.requests, recordedRequest{r.Method, r.RequestURI, string(body), r.Header.Clone()})
		if r.Method != http.MethodGet || r.URL.Path != provisioning.ConfigurationPath {
			http.NotFound(w, r)
			return
		}
		cs.peer = r.TLS.PeerCertificates[0]
		_ = json.NewEncoder(w).Encode(cs.response)
	}))
	cs.srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, MinVersion: tls.VersionTLS12}
	cs.srv.StartTLS()
	t.Cleanup(cs.srv.Close)
	return cs
}

func (cs *configServer) rootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cs.srv.Certificate())
	return pool
}

// TestHTTPDeviceConfigFetcher_SendsNoBindingCredential proves the fetch is
// one GET with no query, no body and no credential header: the IDevID of the
// mTLS session is all that names the node.
func TestHTTPDeviceConfigFetcher_SendsNoBindingCredential(t *testing.T) {
	idevid, key, clientCAs := testIDevID(t)
	cs := newConfigServer(t, clientCAs)
	cs.response = map[string]any{"serialNumber": "SN-1", "config": json.RawMessage(deliveredConfigJSON(nil))}

	f := &HTTPDeviceConfigFetcher{BaseURL: cs.srv.URL, Key: key, RootCAs: cs.rootCAs()}
	if _, err := f.FetchDeviceConfig(context.Background(), idevid); err != nil {
		t.Fatalf("FetchDeviceConfig: %v", err)
	}
	if len(cs.requests) != 1 {
		t.Fatalf("server received %d requests, want 1: %+v", len(cs.requests), cs.requests)
	}
	got := cs.requests[0]
	if got.method != http.MethodGet || got.target != provisioning.ConfigurationPath || got.body != "" {
		t.Errorf("request = %s %s with body %q, want a bare GET %s", got.method, got.target, got.body, provisioning.ConfigurationPath)
	}
	for name := range got.header {
		switch name {
		case "Accept", "Accept-Encoding", "User-Agent":
		default:
			t.Errorf("request carries the header %s", name)
		}
	}
}

// TestHTTPDeviceConfigFetcher_FetchesOverIDevIDMTLS proves the real fetcher
// asks for the node's configuration over mTLS with the IDevID enroll-01
// issued, and returns the delivered config document.
func TestHTTPDeviceConfigFetcher_FetchesOverIDevIDMTLS(t *testing.T) {
	idevid, key, clientCAs := testIDevID(t)
	cs := newConfigServer(t, clientCAs)
	delivered := json.RawMessage(deliveredConfigJSON(nil))
	cs.response = map[string]any{"serialNumber": "SN-1", "config": delivered}

	f := &HTTPDeviceConfigFetcher{BaseURL: cs.srv.URL, Key: key, RootCAs: cs.rootCAs()}
	raw, err := f.FetchDeviceConfig(context.Background(), idevid)
	if err != nil {
		t.Fatalf("FetchDeviceConfig: %v", err)
	}
	if cs.peer == nil || !bytes.Equal(cs.peer.Raw, idevid.Raw) {
		t.Fatalf("server did not see the IDevID as the client certificate")
	}
	var got, exp any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("returned config is not JSON: %v", err)
	}
	_ = json.Unmarshal(delivered, &exp)
	gotJSON, _ := json.Marshal(got)
	expJSON, _ := json.Marshal(exp)
	if !bytes.Equal(gotJSON, expJSON) {
		t.Errorf("config = %s, want %s", gotJSON, expJSON)
	}
	if _, err := ParseNBDOverlayDeviceConfig(raw); err != nil {
		t.Errorf("returned config does not parse as the overlay config: %v", err)
	}
}

// TestHTTPDeviceConfigFetcher_Refuses proves the fetcher refuses, so the
// attach stops before the overlay, whenever it cannot fetch the config
// over a verified IDevID mTLS session.
func TestHTTPDeviceConfigFetcher_Refuses(t *testing.T) {
	idevid, key, clientCAs := testIDevID(t)
	_, otherKey, _ := testIDevID(t)
	cs := newConfigServer(t, clientCAs)
	cs.response = map[string]any{"config": json.RawMessage(deliveredConfigJSON(nil)), "status": "ok"}
	base := func() *HTTPDeviceConfigFetcher {
		return &HTTPDeviceConfigFetcher{BaseURL: cs.srv.URL, Key: key, RootCAs: cs.rootCAs()}
	}
	cases := []struct {
		name   string
		mutate func(*HTTPDeviceConfigFetcher)
		cert   *x509.Certificate
		want   string
	}{
		{"no IDevID", func(*HTTPDeviceConfigFetcher) {}, nil, "IDevID"},
		{"no key", func(f *HTTPDeviceConfigFetcher) { f.Key = nil }, idevid, "key"},
		{"key not the IDevID's", func(f *HTTPDeviceConfigFetcher) { f.Key = otherKey }, idevid, "does not match"},
		{"no server", func(f *HTTPDeviceConfigFetcher) { f.BaseURL = "" }, idevid, "server"},
		{"plain http", func(f *HTTPDeviceConfigFetcher) { f.BaseURL = strings.Replace(cs.srv.URL, "https", "http", 1) }, idevid, "https"},
		{"no trust roots", func(f *HTTPDeviceConfigFetcher) { f.RootCAs = nil }, idevid, "trust"},
		{"untrusted server", func(f *HTTPDeviceConfigFetcher) { f.RootCAs = x509.NewCertPool() }, idevid, "certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base()
			tc.mutate(f)
			_, err := f.FetchDeviceConfig(context.Background(), tc.cert)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name %q", err, tc.want)
			}
		})
	}

	t.Run("no configuration", func(t *testing.T) {
		cs.response = map[string]any{"serialNumber": "SN-1", "config": nil}
		_, err := base().FetchDeviceConfig(context.Background(), idevid)
		if err == nil || !strings.Contains(err.Error(), "no configuration") {
			t.Fatalf("err = %v, want it to say nothing was delivered", err)
		}
	})
	t.Run("redirect to another origin", func(t *testing.T) {
		moved := httptest.NewUnstartedServer(http.RedirectHandler(cs.srv.URL, http.StatusFound))
		moved.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, MinVersion: tls.VersionTLS12}
		moved.StartTLS()
		defer moved.Close()
		// The target is trusted and would deliver: the origin alone refuses it.
		pool := cs.rootCAs()
		pool.AddCert(moved.Certificate())
		cs.response, cs.peer = map[string]any{"config": json.RawMessage(deliveredConfigJSON(nil))}, nil
		f := &HTTPDeviceConfigFetcher{BaseURL: moved.URL, Key: key, RootCAs: pool}
		_, err := f.FetchDeviceConfig(context.Background(), idevid)
		if !errors.Is(err, configfetch.ErrOrigin) {
			t.Fatalf("err = %v, want ErrOrigin", err)
		}
		if cs.peer != nil {
			t.Fatal("the IDevID was presented to another origin")
		}
	})
	t.Run("oversized response", func(t *testing.T) {
		cs.response = map[string]any{"config": strings.Repeat("x", configfetch.MaxResponse)}
		_, err := base().FetchDeviceConfig(context.Background(), idevid)
		if !errors.Is(err, configfetch.ErrTooLarge) {
			t.Fatalf("err = %v, want ErrTooLarge", err)
		}
	})
	t.Run("server error", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(restwire.WebServiceResponse{Code: http.StatusServiceUnavailable, Error: "device store down"})
		}))
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		f := &HTTPDeviceConfigFetcher{BaseURL: srv.URL, Key: key, RootCAs: pool}
		_, err := f.FetchDeviceConfig(context.Background(), idevid)
		if err == nil || !strings.Contains(err.Error(), "device store down") {
			t.Fatalf("err = %v, want the server's error", err)
		}
	})
	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{
		{"truncated refusal", http.StatusNotFound, "HTTP 404: Not Found"},
		{"truncated configuration", http.StatusOK, configfetch.ErrConnection.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(tc.status)
				if tc.status == http.StatusOK {
					_, _ = w.Write([]byte(`{"config":` + string(deliveredConfigJSON(nil)) + `}`))
					return
				}
				_, _ = w.Write([]byte(`{"code":404,"err`))
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, MinVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			f := &HTTPDeviceConfigFetcher{BaseURL: srv.URL, Key: key, RootCAs: pool}
			got, err := f.FetchDeviceConfig(context.Background(), idevid)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name %q", err, tc.want)
			}
			if got != nil {
				t.Fatal("a truncated answer delivered a configuration")
			}
		})
	}
}

// A device-configuration response carries the overlay private key in
// base64: the response buffer is zeroed once it is decoded, whether or not
// it decodes, and the returned configuration does not share its memory.
func TestDecodeDeviceConfigResponse_ZeroesTheResponseBuffer(t *testing.T) {
	const config = `{"diskless_nbd":{"overlay":{"private_key":"c2VjcmV0"}}}`
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{"delivered", http.StatusOK, `{"serialNumber":"SN-1","config":` + config + `}`, false},
		{"refused", http.StatusForbidden, `{"success":false,"error":"denied","config":` + config + `}`, true},
		{"undecodable payload", http.StatusOK, `{"config":` + config + `,"serialNumber":1}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.body)
			got, err := decodeDeviceConfigResponse(tc.status, raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if !bytes.Equal(raw, make([]byte, len(raw))) {
				t.Fatalf("response buffer not zeroed: %q", raw)
			}
			if tc.wantErr {
				return
			}
			if string(got) != config {
				t.Fatalf("config = %q, want %q", got, config)
			}
		})
	}
}
