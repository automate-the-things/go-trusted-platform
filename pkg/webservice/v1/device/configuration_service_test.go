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

package device

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformdevice "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// configurationMarker stands for a value only the device may see.
const configurationMarker = "only-for-node-1"

// ResolveIDevID finds the record that holds leaf, whatever name it carries.
func (f *fakeBootDevices) ResolveIDevID(_ context.Context, identity string, leaf *x509.Certificate) (*entities.Device, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.dev != nil {
		if chain, err := provisioning.ParseCertificateChain([]byte(f.dev.IDevIDCert)); err == nil && chain[0].Equal(leaf) {
			copied := *f.dev
			return &copied, nil
		}
	}
	return nil, &platformdevice.IdentityNotFoundError{Identity: identity, Cause: &MessageError{Msg: "no record"}}
}

func (f *fakeBootProfiles) FindBoundProfile(context.Context, *entities.Device) (*entities.DeviceProfile, error) {
	return f.profile, f.err
}

// configurationFixture is an enrolled device whose profile holds a platform
// configuration, and the log its handler writes.
type configurationFixture struct {
	*bootFixture
	log bytes.Buffer
}

func newConfigurationFixture(t *testing.T) *configurationFixture {
	t.Helper()
	f := &configurationFixture{bootFixture: newBootFixture(t)}
	f.profiles.profile.Config = map[string]any{"hostname": configurationMarker}
	return f
}

// get asks for the configuration as the holder of leaf; nil presents none.
func (f *configurationFixture) get(leaf *x509.Certificate) *httptest.ResponseRecorder {
	logger := logging.NewLogger(slog.LevelDebug, &f.log)
	handler := NewHandler(logger, response.NewResponseWriter(logger, nil), nil, nil,
		WithConfigurationService(NewConfigurationService(f.devices, f.profiles, f.ca)))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/device/configuration", nil)
	req.TLS = &tls.ConnectionState{}
	if leaf != nil {
		req.TLS.PeerCertificates = []*x509.Certificate{leaf}
		req = req.WithContext(context.WithValue(req.Context(), ContextKeyDeviceSerial, leaf.Subject.CommonName))
	}
	rec := httptest.NewRecorder()
	handler.GetConfiguration(rec, req)
	return rec
}

// requireRefused asserts a 403 that carries neither the configuration nor
// the reason, which goes to the server's log.
func (f *configurationFixture) requireRefused(t *testing.T, rec *httptest.ResponseRecorder, reason string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Contains(t, rec.Body.String(), ErrConfigurationRefused{}.Error())
	assert.NotContains(t, rec.Body.String(), configurationMarker)
	assert.NotContains(t, rec.Body.String(), reason)
	assert.Contains(t, f.log.String(), reason)
}

func TestConfiguration_ServesTheBoundProfile(t *testing.T) {
	for _, state := range []entities.DeviceState{entities.DeviceStateAttested, entities.DeviceStateQuarantined} {
		t.Run(string(state), func(t *testing.T) {
			f := newConfigurationFixture(t)
			f.devices.dev.State = state

			rec := f.get(f.pki.leaf)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			var got provisioning.ConfigurationResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			assert.Equal(t, "SN-42", got.SerialNumber)
			assert.JSONEq(t, `{"hostname":"`+configurationMarker+`"}`, string(got.Config))

			assert.Contains(t, f.log.String(), "SN-42", "the delivery itself is logged")
			assert.NotContains(t, f.log.String(), configurationMarker, "the configuration is not")
		})
	}
}

func TestConfiguration_NoCertificateRefused(t *testing.T) {
	f := newConfigurationFixture(t)
	f.requireRefused(t, f.get(nil), "no client certificate presented")

	// The service refuses on its own, whichever transport calls it.
	_, err := NewConfigurationService(f.devices, f.profiles, f.ca).Configuration(context.Background(), "node-1.example", nil)
	var refused ErrConfigurationRefused
	require.ErrorAs(t, err, &refused)
}

func TestConfiguration_CertificateNotRecordedRefused(t *testing.T) {
	t.Run("same name and CA, another certificate", func(t *testing.T) {
		f := newConfigurationFixture(t)
		other, _, _ := f.pki.issue(t, "node-1.example", x509.ExtKeyUsageClientAuth)
		f.requireRefused(t, f.get(other), "no device records the presented certificate")
	})
	t.Run("recorded certificate of another CA", func(t *testing.T) {
		f := newConfigurationFixture(t)
		foreign := newBootPKI(t)
		f.devices.dev.IDevIDCert = foreign.chainPEM
		f.requireRefused(t, f.get(foreign.leaf), "does not chain to the platform CA")
	})
	t.Run("no certificate recorded", func(t *testing.T) {
		f := newConfigurationFixture(t)
		f.devices.dev.IDevIDCert = ""
		f.requireRefused(t, f.get(f.pki.leaf), "no device records the presented certificate")
	})
	t.Run("unknown device", func(t *testing.T) {
		f := newConfigurationFixture(t)
		f.devices.err = &platformdevice.IdentityNotFoundError{Identity: "node-1.example", Cause: &MessageError{Msg: "no record"}}
		f.requireRefused(t, f.get(f.pki.leaf), "no device records the presented certificate")
	})
}

func TestConfiguration_RevokedDeviceRefused(t *testing.T) {
	for _, state := range []entities.DeviceState{entities.DeviceStateRevoked, entities.DeviceStateSuspended} {
		t.Run(string(state), func(t *testing.T) {
			f := newConfigurationFixture(t)
			f.devices.dev.State = state
			f.requireRefused(t, f.get(f.pki.leaf), "device is "+string(state))
		})
	}
}

func TestConfiguration_DeviceWithoutProfile(t *testing.T) {
	t.Run("no profile", func(t *testing.T) {
		f := newConfigurationFixture(t)
		f.profiles.err = platformdevice.ErrNoProfileForDevice{}
		rec := f.get(f.pki.leaf)
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), "an absence is this device's and may end")
		assert.Contains(t, rec.Body.String(), ErrConfigurationUnbound{Serial: "SN-42"}.Error())
	})
	t.Run("a profile with no configuration", func(t *testing.T) {
		f := newConfigurationFixture(t)
		f.profiles.profile.Config = nil
		assert.Equal(t, http.StatusNotFound, f.get(f.pki.leaf).Code)
	})
}

func TestConfiguration_ServerFaultIsNotARefusal(t *testing.T) {
	cause := &MessageError{Msg: "store down"}
	for name, breakIt := range map[string]func(*configurationFixture){
		"device lookup":  func(f *configurationFixture) { f.devices.err = cause },
		"profile lookup": func(f *configurationFixture) { f.profiles.err = cause },
		"CA bundle":      func(f *configurationFixture) { f.ca.err = cause },
	} {
		t.Run(name, func(t *testing.T) {
			f := newConfigurationFixture(t)
			breakIt(f)
			rec := f.get(f.pki.leaf)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		})
	}
	t.Run("not configured", func(t *testing.T) {
		f := newConfigurationFixture(t)
		assert.Nil(t, NewConfigurationService(nil, f.profiles, f.ca))
		handler := NewHandler(newTestLogger(), newTestResponseWriter(), nil, nil, WithConfigurationService(nil))
		rec := httptest.NewRecorder()
		handler.GetConfiguration(rec, httptest.NewRequest(http.MethodGet, "/api/v1/device/configuration", nil))
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

// TestConfiguration_SeveralProfilesHoldTheEK proves that a device whose EK two
// profiles hold gets a server fault, and that the server's log, not the answer,
// names both profiles, so that an operator can settle it.
func TestConfiguration_SeveralProfilesHoldTheEK(t *testing.T) {
	ctx := context.Background()
	f := newConfigurationFixture(t)
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	profiles, err := platformdevice.NewProfileService(platformdevice.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	ek := newEKCertPEMForWebserviceTest(t)
	f.devices.dev.EKCert = ek
	ids := []uint64{4801517, 4801518}
	for _, id := range ids {
		require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: id, Name: "p" + strconv.FormatUint(id, 10),
			Role: entities.DeviceRoleWorker, EKCert: ek, Config: map[string]any{"hostname": configurationMarker}}))
	}
	_, f.profiles.err = profiles.FindBoundProfile(ctx, f.devices.dev)
	require.Error(t, f.profiles.err)

	rec := f.get(f.pki.leaf)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	for _, id := range ids {
		assert.Contains(t, f.log.String(), strconv.FormatUint(id, 10), "the log names the profile")
		assert.NotContains(t, rec.Body.String(), strconv.FormatUint(id, 10), "the answer does not")
	}
	assert.NotContains(t, rec.Body.String(), configurationMarker)
	assert.NotContains(t, f.log.String(), configurationMarker)
}
