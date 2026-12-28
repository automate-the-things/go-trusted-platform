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
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

const (
	bootFetchEKSerial = "ek-7"
	bootFetchMAC      = "52:54:00:12:34:56"
	bootFetchEABKeyID = "eab-1"
	// bootFetchHMACKey is 32 bytes whose encoding holds both '-' and '_', so
	// the URL alphabet cannot be mistaken for the standard one.
	bootFetchHMACKey = "\xfb\xef\xbe\xff\xff\xff6789abcdef0123456789abcdef"
	bootFetchProfile = 7
)

// bootFetchProfiles resolves the one device the test provisions.
type bootFetchProfiles struct{}

func (p bootFetchProfiles) FindConfigForDevice(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if ekSerial != bootFetchEKSerial || mac != bootFetchMAC {
		return nil, assert.AnError
	}
	return p.Get(ctx, bootFetchProfile)
}

func (bootFetchProfiles) Get(_ context.Context, id uint64) (*entities.DeviceProfile, error) {
	return &entities.DeviceProfile{ID: id, Config: json.RawMessage(servedDeviceConfig)}, nil
}

// bootFetchEAB accepts the one credential issued for the profile and refuses
// any other key id or key.
type bootFetchEAB struct{ eab.Service }

func (bootFetchEAB) Validate(_ context.Context, keyID string, hmacKey []byte) (*eab.Credential, error) {
	if keyID != bootFetchEABKeyID || string(hmacKey) != bootFetchHMACKey {
		return nil, eab.ErrInvalidCredential{Reason: "hmac mismatch"}
	}
	return &eab.Credential{ID: 1, KeyID: keyID, Status: eab.StatusActive, ProfileID: bootFetchProfile}, nil
}

// TestDeviceRouter_DisklessClientPresentsItsEABCredential runs a
// config-delivery client against the real configuration handler and service with an EAB
// service wired: the credential the client sends is the one the service
// decodes and validates, and a refused credential reaches the client as the
// server's 401 with no configuration.
func TestDeviceRouter_DisklessClientPresentsItsEABCredential(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, nil)
	requireEKMatch := false
	idevid, key, clientCAs := selfSignedClientCert(t)
	service, err := configdelivery.NewService(configdelivery.ServiceParams{
		ProfileService: bootFetchProfiles{},
		EABService:     bootFetchEAB{},
		RequireEKMatch: &requireEKMatch,
		IDevIDChecker:  enrolledFleet{firstID: bootFetchProfile, idevids: []*x509.Certificate{idevid}}.checker(),
		Logger:         logger,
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
	fetch := func(keyID, hmacKey string) (int, []byte) {
		status, config, _ := requestDeliveredConfig(t, client, srv.URL, configdelivery.ConfigRequest{
			MACAddress: bootFetchMAC,
			EKSerial:   bootFetchEKSerial,
			EABKeyID:   keyID,
			EABHMAC:    base64.RawURLEncoding.EncodeToString([]byte(hmacKey)),
		})
		return status, config
	}

	status, got := fetch(bootFetchEABKeyID, bootFetchHMACKey)
	require.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, servedDeviceConfig, string(got))

	status, got = fetch(bootFetchEABKeyID, "another key of thirty-two bytes!")
	assert.Equal(t, http.StatusUnauthorized, status, "a key that is not the credential's")
	assert.Nil(t, got)

	status, got = fetch("eab-2", bootFetchHMACKey)
	assert.Equal(t, http.StatusUnauthorized, status, "a key id that was not issued")
	assert.Nil(t, got)
}
