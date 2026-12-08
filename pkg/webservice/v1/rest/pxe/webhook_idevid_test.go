// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC

package pxe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// webhookPXE records whether the install-completion webhook reached the
// service, and the device serial the mTLS check put on the context.
type webhookPXE struct {
	platformv1.UnimplementedPXEServiceServer
	called bool
	serial string
}

func (s *webhookPXE) WebhookComplete(ctx context.Context, _ *platformv1.PXEWebhookCompleteRequest) (*platformv1.PXEWebhookCompleteResponse, error) {
	s.called = true
	s.serial, _ = ctx.Value(middleware.ContextKeyDeviceSerial).(string)
	return &platformv1.PXEWebhookCompleteResponse{Status: &platformv1.Status{Success: true}}, nil
}

// passMTLS stands in for the IDevID mTLS check in tests that drive the
// webhook's handler and not its authentication: it lets every request
// through with a fixed device serial.
type passMTLS struct{}

func (passMTLS) Verify(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	next(w, r.WithContext(context.WithValue(r.Context(), middleware.ContextKeyDeviceSerial, "test-device")))
}

// testCA is a self-signed CA that issues client (IDevID-shaped) leaves.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) issueClient(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// idevidWebhookRoot mounts the machine-facing routes behind the REAL mTLS
// middleware trusting only ca.
func idevidWebhookRoot(server platformv1.PXEServiceServer, ca *testCA) *mux.Router {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	w := response.NewResponseWriter(logger, nil)
	r := NewPXERouter(logger, server, w, true)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	r.SetMTLSMiddleware(middleware.NewMTLSMiddleware(logger, w, roots))
	root := mux.NewRouter()
	r.RegisterMachineFacingRoutes(root.PathPrefix("/api/v1").Subrouter())
	return root
}

func postWebhook(router *mux.Router, peers []*x509.Certificate, withTLS bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pxe/webhook/complete",
		strings.NewReader(`{"macAddress":"aa:bb:cc:dd:ee:ff","success":true}`))
	if withTLS {
		req.TLS = &tls.ConnectionState{PeerCertificates: peers}
	} else {
		req.TLS = nil
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestWebhookComplete_RefusesNoCertificate pins row #1695 slice 6: a caller
// that presents no client certificate never reaches the service.
func TestWebhookComplete_RefusesNoCertificate(t *testing.T) {
	ca := newTestCA(t, "IDevID CA")

	t.Run("no TLS", func(t *testing.T) {
		svc := &webhookPXE{}
		rec := postWebhook(idevidWebhookRoot(svc, ca), nil, false)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.False(t, svc.called)
	})
	t.Run("TLS without a peer certificate", func(t *testing.T) {
		svc := &webhookPXE{}
		rec := postWebhook(idevidWebhookRoot(svc, ca), nil, true)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.False(t, svc.called)
	})
}

// TestWebhookComplete_RefusesUntrustedCertificate: a certificate that does
// not chain to the IDevID roots is refused before the service.
func TestWebhookComplete_RefusesUntrustedCertificate(t *testing.T) {
	trusted := newTestCA(t, "IDevID CA")
	rogue := newTestCA(t, "Rogue CA")
	svc := &webhookPXE{}

	rec := postWebhook(idevidWebhookRoot(svc, trusted),
		[]*x509.Certificate{rogue.issueClient(t, "node-1")}, true)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.False(t, svc.called)
}

// TestWebhookComplete_AcceptsIDevID: a trusted IDevID reaches the service,
// which sees the verified device serial on the context.
func TestWebhookComplete_AcceptsIDevID(t *testing.T) {
	ca := newTestCA(t, "IDevID CA")
	svc := &webhookPXE{}

	rec := postWebhook(idevidWebhookRoot(svc, ca),
		[]*x509.Certificate{ca.issueClient(t, "node-1")}, true)

	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, svc.called)
	assert.Equal(t, "node-1", svc.serial)
}

// TestRegisterMachineFacingRoutes_NoMTLSMountsNothing: with the webhook
// enabled but no IDevID check wired, the route fails closed: it is not
// mounted at all rather than published without a credential.
func TestRegisterMachineFacingRoutes_NoMTLSMountsNothing(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	r := NewPXERouter(logger, &webhookPXE{}, response.NewResponseWriter(logger, nil), true)

	assert.Empty(t, registeredPXEPaths(r.RegisterMachineFacingRoutes))
}
