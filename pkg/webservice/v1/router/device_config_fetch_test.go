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

package router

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
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

const servedDeviceConfig = `{"diskless_nbd":{"overlay":{"size_bytes":1024}}}`

// servingConfigurationHandler answers the one route the diskless client calls.
type servingConfigurationHandler struct {
	MockDeviceRestHandler
	configs atomic.Int32
}

func (h *servingConfigurationHandler) GetConfiguration(w http.ResponseWriter, _ *http.Request) {
	h.configs.Add(1)
	_ = json.NewEncoder(w).Encode(provisioning.ConfigurationResponse{
		SerialNumber: "node-7", Config: json.RawMessage(servedDeviceConfig),
	})
}

// requestDeliveredConfig asks the config-delivery routes for a configuration
// as a node without an IDevID does: a nonce, then a request that carries it.
// It returns the status, the configuration (nil when there is none) and the
// whole answer to the second request.
func requestDeliveredConfig(t *testing.T, client *http.Client, baseURL string, req configdelivery.ConfigRequest) (status int, config, answer []byte) {
	t.Helper()
	call := func(method, path string, body []byte, payload any) (int, []byte) {
		httpReq, err := http.NewRequestWithContext(context.Background(), method, baseURL+path, bytes.NewReader(body))
		require.NoError(t, err)
		res, err := client.Do(httpReq)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &restwire.WebServiceResponse{Payload: payload}))
		return res.StatusCode, raw
	}
	var nonce configdelivery.NonceResponse
	status, _ = call(http.MethodGet, "/api/v1/provisioning/config/nonce", nil, &nonce)
	require.Equal(t, http.StatusOK, status)
	req.Nonce = nonce.Nonce
	body, err := json.Marshal(req)
	require.NoError(t, err)
	var delivered struct {
		Config json.RawMessage `json:"config"`
	}
	status, answer = call(http.MethodPost, "/api/v1/provisioning/config", body, &delivered)
	return status, delivered.Config, answer
}

// deviceClient returns a client that trusts rootCAs and presents cert, or no
// certificate when cert is nil.
func deviceClient(t *testing.T, rootCAs *x509.CertPool, cert *x509.Certificate, key *ecdsa.PrivateKey) *http.Client {
	t.Helper()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: rootCAs}
	if cert != nil {
		tlsConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// selfSignedClientCert returns a client certificate, its key and the pool
// that verifies it.
func selfSignedClientCert(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	return selfSignedClientCertFor(t, "node-7")
}

func selfSignedClientCertFor(t *testing.T, commonName string) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}

// TestDeviceRouter_ServesTheDisklessConfigurationClient runs the initrd's
// configuration client against the real machine-facing routes, so the paths
// it asks for cannot drift from the paths the server registers.
func TestDeviceRouter_ServesTheDisklessConfigurationClient(t *testing.T) {
	handler := &servingConfigurationHandler{}
	mtls := &MockMTLSMiddleware{}
	mtls.On("Verify", mock.Anything, mock.Anything, mock.Anything).Return()
	deviceRouter, err := NewDeviceRouter(mtls, handler,
		&MockDeviceCRUDHandler{}, &MockTemplateCRUDHandler{}, &MockConfigDeliveryHandler{}, nil)
	require.NoError(t, err)
	root := mux.NewRouter()
	deviceRouter.RegisterMachineFacingRoutes(root.PathPrefix("/api/v1").Subrouter())

	idevid, key, clientCAs := selfSignedClientCert(t)
	srv := httptest.NewUnstartedServer(root)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	fetcher := &initrd.HTTPDeviceConfigFetcher{
		BaseURL: srv.URL,
		Key:     key,
		RootCAs: rootCAs,
	}
	got, err := fetcher.FetchDeviceConfig(context.Background(), idevid)
	require.NoError(t, err)
	assert.Equal(t, servedDeviceConfig, string(got))
	assert.Equal(t, int32(1), handler.configs.Load(), "configuration handler calls")
	mtls.AssertNumberOfCalls(t, "Verify", 1)
}

// oneProfile resolves every device to the same profile.
type oneProfile struct{ profile *entities.DeviceProfile }

func (o oneProfile) FindConfigForDevice(context.Context, string, string) (*entities.DeviceProfile, error) {
	return o.profile, nil
}

func (o oneProfile) Get(context.Context, uint64) (*entities.DeviceProfile, error) {
	return o.profile, nil
}

// enrolledFleet is the control plane's record of the enrolled nodes: the
// n-th node has the n-th IDevID recorded and the profile with ID firstID+n,
// which holds the n-th of configs when there is one. ca issued the IDevIDs;
// without it each is its own trust anchor.
type enrolledFleet struct {
	firstID uint64
	idevids []*x509.Certificate
	configs []any
	ca      *x509.Certificate
}

func newEnrolledFleet(idevids ...*x509.Certificate) enrolledFleet {
	return enrolledFleet{firstID: 1, idevids: idevids}
}

func (f enrolledFleet) checker() *device.ProfileIDevIDChecker {
	return device.NewProfileIDevIDChecker(f, f, f)
}

func (f enrolledFleet) ResolveIdentity(_ context.Context, identity string) (*entities.Device, error) {
	for i, cert := range f.idevids {
		if cert.Subject.CommonName == identity {
			return &entities.Device{
				ID:         f.firstID + uint64(i),
				Serial:     identity,
				IDevIDCert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			}, nil
		}
	}
	return nil, &devicepkg.IdentityNotFoundError{Identity: identity}
}

func (f enrolledFleet) ResolveIDevID(ctx context.Context, identity string, leaf *x509.Certificate) (*entities.Device, error) {
	for i, cert := range f.idevids {
		if cert.Equal(leaf) {
			return f.ResolveIdentity(ctx, f.idevids[i].Subject.CommonName)
		}
	}
	return nil, &devicepkg.IdentityNotFoundError{Identity: identity}
}

func (f enrolledFleet) FindBoundProfile(ctx context.Context, dev *entities.Device) (*entities.DeviceProfile, error) {
	return f.FindProfileForDevice(ctx, dev)
}

func (f enrolledFleet) FindProfileForDevice(_ context.Context, dev *entities.Device) (*entities.DeviceProfile, error) {
	profile := &entities.DeviceProfile{ID: dev.ID}
	if n := dev.ID - f.firstID; n < uint64(len(f.configs)) {
		profile.Config = f.configs[n]
	}
	return profile, nil
}

func (f enrolledFleet) CABundle() ([]byte, error) {
	if f.ca != nil {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}), nil
	}
	var bundle []byte
	for _, cert := range f.idevids {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return bundle, nil
}

// TestDeviceRouter_DisklessConfigNeedsTheRecordedIDevID uses the production
// listener's client-certificate mode, which lets a request without one reach
// the handler: the service itself must refuse it.
func TestDeviceRouter_DisklessConfigNeedsTheRecordedIDevID(t *testing.T) {
	idevid, key, clientCAs := selfSignedClientCertFor(t, "node-7")
	otherIDevID, otherKey, _ := selfSignedClientCertFor(t, "node-8")
	clientCAs.AddCert(otherIDevID)
	ekCert, _, _ := selfSignedClientCert(t)

	logger := logging.NewLogger(slog.LevelError, nil)
	service, err := configdelivery.NewService(configdelivery.ServiceParams{
		ProfileService: oneProfile{&entities.DeviceProfile{
			ID:     1,
			EKCert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekCert.Raw})),
			Config: json.RawMessage(servedDeviceConfig),
		}},
		IDevIDChecker: newEnrolledFleet(idevid, otherIDevID).checker(),
		Logger:        logger,
	})
	require.NoError(t, err)
	handler, err := configdelivery.NewHandler(configdelivery.HandlerParams{
		Service:        service,
		ResponseWriter: response.NewResponseWriter(logger, nil),
		Logger:         logger,
	})
	require.NoError(t, err)
	deviceRouter, err := NewDeviceRouter(&MockMTLSMiddleware{}, &MockDeviceRestHandler{},
		&MockDeviceCRUDHandler{}, &MockTemplateCRUDHandler{}, handler, nil)
	require.NoError(t, err)
	root := mux.NewRouter()
	deviceRouter.RegisterMachineFacingRoutes(root.PathPrefix("/api/v1").Subrouter())

	srv := httptest.NewUnstartedServer(root)
	srv.TLS = &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  clientCAs,
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	fetch := func(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey) (int, []byte, []byte) {
		t.Helper()
		return requestDeliveredConfig(t, deviceClient(t, rootCAs, cert, key), srv.URL, configdelivery.ConfigRequest{
			MACAddress: "52:54:00:12:34:56",
			EKCert:     base64.StdEncoding.EncodeToString(ekCert.Raw),
			EABKeyID:   "eab-1",
			EABHMAC:    "aG1hYw",
		})
	}
	requireRefused := func(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey) {
		t.Helper()
		status, got, answer := fetch(t, cert, key)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Nil(t, got)
		assert.NotContains(t, string(answer), "diskless_nbd")
		assert.NotContains(t, string(answer), "node-7", "the refusal names no device")
	}

	t.Run("the recorded IDevID gets the configuration", func(t *testing.T) {
		status, got, _ := fetch(t, idevid, key)
		require.Equal(t, http.StatusOK, status)
		assert.JSONEq(t, servedDeviceConfig, string(got))
	})
	t.Run("another enrolled device is refused", func(t *testing.T) {
		requireRefused(t, otherIDevID, otherKey)
	})
	t.Run("no client certificate is refused", func(t *testing.T) {
		requireRefused(t, nil, nil)
	})
}

// issuedClientCert returns a client certificate for commonName that ca
// issued, and its key.
func issuedClientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// TestDeviceRouter_ConfigurationNeedsTheRecordedIDevID runs the initrd's
// client against GET /device/configuration with the handler, the service and
// the mTLS middleware wired as HandlerRegistry wires them, on a listener that
// lets a request without a client certificate reach the route.
func TestDeviceRouter_ConfigurationNeedsTheRecordedIDevID(t *testing.T) {
	const otherConfig = `{"hostname":"only-for-node-8"}`
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "platform CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, &x509.Certificate{Subject: pkix.Name{CommonName: "platform CA"}}, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	idevid, key := issuedClientCert(t, ca, caKey, "node-7")
	otherIDevID, otherKey := issuedClientCert(t, ca, caKey, "node-8")
	// The listener and the middleware accept this one: only the record tells
	// it from the device's own.
	unrecorded, unrecordedKey := issuedClientCert(t, ca, caKey, "node-7")

	fleet := newEnrolledFleet(idevid, otherIDevID)
	fleet.ca = ca
	fleet.configs = []any{json.RawMessage(servedDeviceConfig), json.RawMessage(otherConfig)}
	bundle, err := fleet.CABundle()
	require.NoError(t, err)
	clientCAs := x509.NewCertPool()
	require.True(t, clientCAs.AppendCertsFromPEM(bundle))

	logger := logging.NewLogger(slog.LevelError, nil)
	writer := response.NewResponseWriter(logger, nil)
	handler := device.NewHandler(logger, writer, nil, nil,
		device.WithConfigurationService(device.NewConfigurationService(fleet, fleet, fleet)))
	deviceRouter, err := NewDeviceRouter(middleware.NewMTLSMiddleware(logger, writer, clientCAs), handler,
		&MockDeviceCRUDHandler{}, &MockTemplateCRUDHandler{}, &MockConfigDeliveryHandler{}, nil)
	require.NoError(t, err)
	root := mux.NewRouter()
	deviceRouter.RegisterMachineFacingRoutes(root.PathPrefix("/api/v1").Subrouter())

	srv := httptest.NewUnstartedServer(root)
	srv.TLS = &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  clientCAs,
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	fetch := func(cert *x509.Certificate, key *ecdsa.PrivateKey) ([]byte, error) {
		return (&initrd.HTTPDeviceConfigFetcher{BaseURL: srv.URL, Key: key, RootCAs: rootCAs}).
			FetchDeviceConfig(context.Background(), cert)
	}

	t.Run("the recorded IDevID gets its configuration", func(t *testing.T) {
		got, err := fetch(idevid, key)
		require.NoError(t, err)
		assert.JSONEq(t, servedDeviceConfig, string(got))
	})
	t.Run("another enrolled device gets only its own", func(t *testing.T) {
		got, err := fetch(otherIDevID, otherKey)
		require.NoError(t, err)
		assert.JSONEq(t, otherConfig, string(got))
	})
	t.Run("an unrecorded certificate with the device's name is refused", func(t *testing.T) {
		got, err := fetch(unrecorded, unrecordedKey)
		require.ErrorContains(t, err, "HTTP 403")
		assert.Nil(t, got)
		assert.NotContains(t, err.Error(), "node-7", "the refusal names no device")
	})
	t.Run("no client certificate is refused", func(t *testing.T) {
		// The initrd's client does not send a request without an IDevID.
		res, err := deviceClient(t, rootCAs, nil, nil).Get(srv.URL + provisioning.ConfigurationPath)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		answer, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
		assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
		assert.NotContains(t, string(answer), "diskless_nbd")
		assert.NotContains(t, string(answer), "node-7", "the refusal names no device")
	})
}

// TestDeviceRouter_DisklessClientPresentsItsEK runs a config-delivery client
// against the real configuration service, whose default releases a profile
// only to the node that presents the prestaged EK certificate.
func TestDeviceRouter_DisklessClientPresentsItsEK(t *testing.T) {
	ekCert, _, _ := selfSignedClientCert(t)
	otherEK, _, _ := selfSignedClientCert(t)
	idevid, key, clientCAs := selfSignedClientCert(t)
	logger := logging.NewLogger(slog.LevelError, nil)
	service, err := configdelivery.NewService(configdelivery.ServiceParams{
		ProfileService: oneProfile{&entities.DeviceProfile{
			ID:     1,
			EKCert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekCert.Raw})),
			Config: json.RawMessage(servedDeviceConfig),
		}},
		IDevIDChecker: newEnrolledFleet(idevid).checker(),
		Logger:        logger,
	})
	require.NoError(t, err)
	handler, err := configdelivery.NewHandler(configdelivery.HandlerParams{
		Service:        service,
		ResponseWriter: response.NewResponseWriter(logger, nil),
		Logger:         logger,
	})
	require.NoError(t, err)
	deviceRouter, err := NewDeviceRouter(&MockMTLSMiddleware{}, &MockDeviceRestHandler{},
		&MockDeviceCRUDHandler{}, &MockTemplateCRUDHandler{}, handler, nil)
	require.NoError(t, err)
	root := mux.NewRouter()
	deviceRouter.RegisterMachineFacingRoutes(root.PathPrefix("/api/v1").Subrouter())

	srv := httptest.NewUnstartedServer(root)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(srv.Certificate())

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      rootCAs,
		Certificates: []tls.Certificate{{Certificate: [][]byte{idevid.Raw}, PrivateKey: key}},
	}}}
	defer client.CloseIdleConnections()
	fetch := func(ek *x509.Certificate) (int, []byte) {
		req := configdelivery.ConfigRequest{MACAddress: "52:54:00:12:34:56", EABKeyID: "eab-1", EABHMAC: "aG1hYw"}
		if ek != nil {
			req.EKCert = base64.StdEncoding.EncodeToString(ek.Raw)
		}
		status, config, _ := requestDeliveredConfig(t, client, srv.URL, req)
		return status, config
	}

	status, got := fetch(ekCert)
	require.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, servedDeviceConfig, string(got))

	status, got = fetch(nil)
	assert.Equal(t, http.StatusForbidden, status, "a node that presents no EK certificate")
	assert.Nil(t, got)
	status, got = fetch(otherEK)
	assert.Equal(t, http.StatusForbidden, status, "a node that presents another EK certificate")
	assert.Nil(t, got)
}
