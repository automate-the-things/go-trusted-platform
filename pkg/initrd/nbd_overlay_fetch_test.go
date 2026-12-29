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
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	// request is the config request as decoded by its JSON names, the
	// tags of configdelivery.ConfigRequest (that package imports this one
	// through vtpm, so the test cannot import it).
	request  map[string]string
	nonces   int
	response any
}

// newConfigServer serves configdelivery's nonce and config routes over TLS
// that requires a client certificate from clientCAs, in the
// restwire envelope the real handler writes.
func newConfigServer(t *testing.T, clientCAs *x509.CertPool) *configServer {
	t.Helper()
	cs := &configServer{}
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, payload any) {
		_ = json.NewEncoder(w).Encode(restwire.WebServiceResponse{Code: http.StatusOK, Success: true, Payload: payload})
	}
	mux.HandleFunc("GET "+deviceConfigNoncePath, func(w http.ResponseWriter, r *http.Request) {
		cs.nonces++
		write(w, map[string]string{"nonce": "nonce-1"})
	})
	mux.HandleFunc("POST "+deviceConfigPath, func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 {
			cs.peer = r.TLS.PeerCertificates[0]
		}
		if err := json.NewDecoder(r.Body).Decode(&cs.request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		write(w, cs.response)
	})
	cs.srv = httptest.NewUnstartedServer(mux)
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

// TestHTTPDeviceConfigFetcher_FetchesOverIDevIDMTLS proves the real fetcher
// asks configdelivery for the node's configuration over mTLS with the IDevID
// enroll-01 issued: nonce first, then the config request carrying the
// node's identity fields, and it returns the delivered config document.
func TestHTTPDeviceConfigFetcher_FetchesOverIDevIDMTLS(t *testing.T) {
	idevid, key, clientCAs := testIDevID(t)
	ekCert, _, _ := testIDevID(t)
	cs := newConfigServer(t, clientCAs)
	delivered := json.RawMessage(deliveredConfigJSON(nil))
	cs.response = map[string]any{"config": delivered, "status": "ok"}

	f := &HTTPDeviceConfigFetcher{
		BaseURL:    cs.srv.URL,
		Key:        key,
		RootCAs:    cs.rootCAs(),
		MACAddress: "52:54:00:12:34:56",
		EKSerial:   "ek-7",
		EKCert:     ekCert,
		EABKeyID:   "eab-1",
		EABHMAC:    "aG1hYw",
	}
	raw, err := f.FetchDeviceConfig(context.Background(), idevid)
	if err != nil {
		t.Fatalf("FetchDeviceConfig: %v", err)
	}
	if cs.peer == nil || !bytes.Equal(cs.peer.Raw, idevid.Raw) {
		t.Fatalf("server did not see the IDevID as the client certificate")
	}
	if cs.nonces != 1 {
		t.Errorf("nonce fetched %d times, want 1", cs.nonces)
	}
	want := map[string]string{"ek_serial": "ek-7", "mac_address": "52:54:00:12:34:56", "ek_cert": base64.StdEncoding.EncodeToString(ekCert.Raw), "eab_key_id": "eab-1", "eab_hmac": "aG1hYw", "nonce": "nonce-1"}
	if !maps.Equal(cs.request, want) {
		t.Errorf("request = %+v, want %+v", cs.request, want)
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
		return &HTTPDeviceConfigFetcher{BaseURL: cs.srv.URL, Key: key, RootCAs: cs.rootCAs(), MACAddress: "52:54:00:12:34:56"}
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

	t.Run("pending approval", func(t *testing.T) {
		cs.response = map[string]any{"session_id": "s-1", "provision_url": "https://cp/s-1", "poll_interval_seconds": 5}
		_, err := base().FetchDeviceConfig(context.Background(), idevid)
		if err == nil || !strings.Contains(err.Error(), "s-1") {
			t.Fatalf("err = %v, want the pending session named", err)
		}
	})
	t.Run("server error", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+deviceConfigNoncePath, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(restwire.WebServiceResponse{Code: http.StatusServiceUnavailable, Error: "nonce store down"})
		})
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		defer srv.Close()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		f := &HTTPDeviceConfigFetcher{BaseURL: srv.URL, Key: key, RootCAs: pool}
		_, err := f.FetchDeviceConfig(context.Background(), idevid)
		if err == nil || !strings.Contains(err.Error(), "nonce store down") {
			t.Fatalf("err = %v, want the server's error", err)
		}
	})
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
		{"delivered", http.StatusOK, `{"success":true,"payload":{"status":"ok","config":` + config + `}}`, false},
		{"refused", http.StatusForbidden, `{"success":false,"error":"denied","payload":{"config":` + config + `}}`, true},
		{"undecodable payload", http.StatusOK, `{"success":true,"payload":{"config":` + config + `,"status":1}}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.body)
			payload, err := decodeDeviceConfigResponse(tc.status, raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if !bytes.Equal(raw, make([]byte, len(raw))) {
				t.Fatalf("response buffer not zeroed: %q", raw)
			}
			if tc.wantErr {
				return
			}
			if string(payload.Config) != config {
				t.Fatalf("config = %q, want %q", payload.Config, config)
			}
		})
	}
}
