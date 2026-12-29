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
	"github.com/stretchr/testify/require"

	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

const servedDeviceConfig = `{"diskless_nbd":{"overlay":{"size_bytes":1024}}}`

// servingConfigHandler answers the two routes the diskless client calls.
type servingConfigHandler struct {
	MockConfigDeliveryHandler
	nonces  atomic.Int32
	configs atomic.Int32
}

func (h *servingConfigHandler) GetNonce(w http.ResponseWriter, _ *http.Request) {
	h.nonces.Add(1)
	writeDevicePayload(w, configdelivery.NonceResponse{Nonce: "nonce-1"})
}

func (h *servingConfigHandler) FetchConfig(w http.ResponseWriter, r *http.Request) {
	h.configs.Add(1)
	var req configdelivery.ConfigRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Nonce != "nonce-1" {
		http.Error(w, "the request does not carry the issued nonce", http.StatusBadRequest)
		return
	}
	writeDevicePayload(w, configdelivery.ConfigResponse{Config: json.RawMessage(servedDeviceConfig), Status: "ok"})
}

func writeDevicePayload(w http.ResponseWriter, payload any) {
	_ = json.NewEncoder(w).Encode(restwire.WebServiceResponse{Code: http.StatusOK, Success: true, Payload: payload})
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
	handler := &servingConfigHandler{}
	deviceRouter, err := NewDeviceRouter(&MockMTLSMiddleware{}, &MockDeviceRestHandler{},
		&MockDeviceCRUDHandler{}, &MockTemplateCRUDHandler{}, handler, nil)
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
		BaseURL:    srv.URL,
		Key:        key,
		RootCAs:    rootCAs,
		MACAddress: "52:54:00:12:34:56",
	}
	got, err := fetcher.FetchDeviceConfig(context.Background(), idevid)
	require.NoError(t, err)
	assert.Equal(t, servedDeviceConfig, string(got))
	assert.Equal(t, int32(1), handler.nonces.Load(), "nonce handler calls")
	assert.Equal(t, int32(1), handler.configs.Load(), "config handler calls")
}

// oneProfile resolves every device to the same profile.
type oneProfile struct{ profile *entities.DeviceProfile }

func (o oneProfile) FindConfigForDevice(context.Context, string, string) (*entities.DeviceProfile, error) {
	return o.profile, nil
}

func (o oneProfile) Get(context.Context, uint64) (*entities.DeviceProfile, error) {
	return o.profile, nil
}

// TestDeviceRouter_DisklessClientPresentsItsEK runs the initrd's client
// against the real configuration service, whose default releases a profile
// only to the node that presents the prestaged EK certificate.
// enrolledFleet is the control plane's record of the enrolled nodes: the
// n-th node has the n-th IDevID recorded and the profile with ID firstID+n.
type enrolledFleet struct {
	firstID uint64
	idevids []*x509.Certificate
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

func (f enrolledFleet) FindProfileForDevice(_ context.Context, dev *entities.Device) (*entities.DeviceProfile, error) {
	return &entities.DeviceProfile{ID: dev.ID}, nil
}

func (f enrolledFleet) CABundle() ([]byte, error) {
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

	fetch := func(cert *x509.Certificate, key *ecdsa.PrivateKey) ([]byte, error) {
		return (&initrd.HTTPDeviceConfigFetcher{
			BaseURL:    srv.URL,
			Key:        key,
			RootCAs:    rootCAs,
			MACAddress: "52:54:00:12:34:56",
			EKCert:     ekCert,
			EABKeyID:   "eab-1",
			EABHMAC:    "aG1hYw",
		}).FetchDeviceConfig(context.Background(), cert)
	}

	t.Run("the recorded IDevID gets the configuration", func(t *testing.T) {
		got, err := fetch(idevid, key)
		require.NoError(t, err)
		assert.JSONEq(t, servedDeviceConfig, string(got))
	})
	t.Run("another enrolled device is refused", func(t *testing.T) {
		_, err := fetch(otherIDevID, otherKey)
		assert.ErrorContains(t, err, "HTTP 403")
	})
	t.Run("no client certificate is refused", func(t *testing.T) {
		nonce, err := service.IssueNonce()
		require.NoError(t, err)
		body, err := json.Marshal(configdelivery.ConfigRequest{
			MACAddress: "52:54:00:12:34:56",
			EKCert:     base64.StdEncoding.EncodeToString(ekCert.Raw),
			EABKeyID:   "eab-1",
			EABHMAC:    "aG1hYw",
			Nonce:      nonce,
		})
		require.NoError(t, err)
		resp, err := srv.Client().Post(srv.URL+"/api/v1/provisioning/config", "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
		assert.NotContains(t, string(answer), "diskless_nbd")
		assert.NotContains(t, string(answer), "node-7", "the refusal names no device")
	})
}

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

	fetch := func(ek *x509.Certificate) ([]byte, error) {
		return (&initrd.HTTPDeviceConfigFetcher{
			BaseURL:    srv.URL,
			Key:        key,
			RootCAs:    rootCAs,
			MACAddress: "52:54:00:12:34:56",
			EKCert:     ek,
			EABKeyID:   "eab-1",
			EABHMAC:    "aG1hYw",
		}).FetchDeviceConfig(context.Background(), idevid)
	}

	got, err := fetch(ekCert)
	require.NoError(t, err)
	assert.JSONEq(t, servedDeviceConfig, string(got))

	_, err = fetch(nil)
	assert.ErrorContains(t, err, "HTTP 403", "a node that presents no EK certificate")
	_, err = fetch(otherEK)
	assert.ErrorContains(t, err, "HTTP 403", "a node that presents another EK certificate")
}
