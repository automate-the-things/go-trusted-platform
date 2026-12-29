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

//go:build integration

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	devicehandler "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
)

// configurationCA issues the server certificate and the IDevIDs, as the
// platform CA does.
type configurationCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newConfigurationCA(t *testing.T) *configurationCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "platform CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &configurationCA{cert: cert, key: key}
}

// CABundle is the platform CA's PEM bundle.
func (ca *configurationCA) CABundle() ([]byte, error) { return certificatePEM(ca.cert), nil }

func (ca *configurationCA) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

func (ca *configurationCA) issue(t *testing.T, serial int64, name string, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

func certificatePEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// TestProvisionConfigurationWithIDevID drives the webservice's machine-facing
// device router over TLS 1.3 with the client an enrolled machine uses, on the
// device and profile services the webservice uses. The devcontainer's
// platformd serves no webservice, so the test serves the router itself.
func TestProvisionConfigurationWithIDevID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	logger := logging.DefaultLogger()

	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	store := device.NewDatastore(storage, logger)
	devices, err := device.NewService(store)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(store)
	require.NoError(t, err)

	ca := newConfigurationCA(t)
	serial := uniqueID("cfg-node")
	idevid, idevidKey := ca.issue(t, 2, serial, x509.ExtKeyUsageClientAuth)
	ek, _ := ca.issue(t, 6, "EK of "+serial, x509.ExtKeyUsageClientAuth)
	want := map[string]any{"platform": map[string]any{"hostname": serial}}
	// The record the bootstrap seeder writes: a MAC rule and the node's EK
	// certificate, with no EK serial.
	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{
		ID:         device.NewID(),
		Name:       serial,
		Role:       entities.DeviceRoleWorker,
		MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00:12:34:56"},
		Config:     want,
		EKCert:     string(certificatePEM(ek)),
	}))
	enrolled := &entities.Device{
		Serial:     serial,
		Model:      "X10",
		IDevIDCert: string(certificatePEM(idevid)),
		EKCert:     string(certificatePEM(ek)),
	}
	require.NoError(t, devices.Create(ctx, enrolled))

	server := serveDeviceRoutes(t, logger, ca, devices, profiles)
	fetch := func(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey) (*provisioning.ConfigurationResponse, error) {
		t.Helper()
		client, err := provisioning.NewClient(&provisioning.ClientConfig{
			ServerURL:   server.URL,
			Certificate: cert,
			PrivateKey:  key,
			CACertPool:  ca.pool(),
			Timeout:     30 * time.Second,
		}, logger)
		require.NoError(t, err)
		defer client.Close()
		return client.FetchConfiguration(ctx)
	}

	t.Run("the recorded IDevID fetches the configuration", func(t *testing.T) {
		got, err := fetch(t, idevid, idevidKey)
		require.NoError(t, err)
		require.Equal(t, serial, got.SerialNumber)
		require.NoError(t, assertConfigJSONEqual(got.Config, want))
	})

	t.Run("a request without a certificate is refused", func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: ca.pool(), MinVersion: tls.VersionTLS13,
		}}}
		defer client.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+provisioning.ConfigurationPath, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("another certificate of the same name is refused", func(t *testing.T) {
		other, otherKey := ca.issue(t, 3, serial, x509.ExtKeyUsageClientAuth)
		_, err := fetch(t, other, otherKey)
		require.ErrorIs(t, err, provisioning.ErrServerError)
		require.ErrorContains(t, err, "server returned status 403")
	})

	t.Run("a device of the same model does not get the bound profile", func(t *testing.T) {
		name := uniqueID("no-profile-node")
		cert, key := ca.issue(t, 4, name, x509.ExtKeyUsageClientAuth)
		otherEK, _ := ca.issue(t, 7, "EK of "+name, x509.ExtKeyUsageClientAuth)
		modelProfile := &entities.DeviceProfile{
			ID:         device.NewID(),
			Name:       uniqueID("x10"),
			Role:       entities.DeviceRoleWorker,
			MatchRules: &entities.ProfileMatchRules{Model: "X10"},
			Config:     map[string]any{"platform": map[string]any{"hostname": "of another device"}},
		}
		require.NoError(t, profiles.Save(ctx, modelProfile))
		require.NoError(t, devices.Create(ctx, &entities.Device{
			Serial:     name,
			Model:      "X10",
			IDevIDCert: string(certificatePEM(cert)),
			EKCert:     string(certificatePEM(otherEK)),
		}))
		_, err := fetch(t, cert, key)
		require.ErrorIs(t, err, provisioning.ErrConfigurationNotBound)
	})

	t.Run("a device whose hostname is another device's serial gets its own configuration", func(t *testing.T) {
		name := uniqueID("same-name-node")
		// The certificate names the hostname, which is the first device's serial.
		cert, key := ca.issue(t, 8, serial, x509.ExtKeyUsageClientAuth)
		ownEK, _ := ca.issue(t, 9, "EK of "+name, x509.ExtKeyUsageClientAuth)
		own := map[string]any{"platform": map[string]any{"hostname": name}}
		require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{
			ID:     device.NewID(),
			Name:   name,
			Role:   entities.DeviceRoleWorker,
			Config: own,
			EKCert: string(certificatePEM(ownEK)),
		}))
		require.NoError(t, devices.Create(ctx, &entities.Device{
			Serial:     name,
			Hostname:   serial,
			IDevIDCert: string(certificatePEM(cert)),
			EKCert:     string(certificatePEM(ownEK)),
		}))
		got, err := fetch(t, cert, key)
		require.NoError(t, err)
		require.Equal(t, name, got.SerialNumber)
		require.NoError(t, assertConfigJSONEqual(got.Config, own))
	})
}

// serveDeviceRoutes serves the machine-facing device routes over TLS 1.3 the
// way the webservice does.
func serveDeviceRoutes(t *testing.T, logger *logging.Logger, ca *configurationCA, devices *device.Service, profiles *device.ProfileService) *httptest.Server {
	t.Helper()
	writer := response.NewResponseWriter(logger, nil)
	handler := devicehandler.NewHandler(logger, writer, nil, nil,
		devicehandler.WithConfigurationService(devicehandler.NewConfigurationService(devices, profiles, ca)))
	deviceRouter, err := router.NewDeviceRouter(
		middleware.NewMTLSMiddleware(logger, writer, ca.pool()),
		handler,
		struct {
			devicehandler.DeviceCRUDHandler
		}{},
		struct {
			devicehandler.TemplateCRUDHandler
		}{},
		nil,
		nil,
	)
	require.NoError(t, err)
	routes := mux.NewRouter()
	deviceRouter.RegisterMachineFacingRoutes(routes.PathPrefix("/api/v1").Subrouter())

	cert, key := ca.issue(t, 5, "control plane", x509.ExtKeyUsageServerAuth)
	server := httptest.NewUnstartedServer(routes)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    ca.pool(),
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
