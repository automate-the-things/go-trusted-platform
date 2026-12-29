package device

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// TestCRUDHandler_UpdateProfile_OmittedAndClearedEK proves that a PUT tells an
// omitted EK field, which keeps the stored value, from an explicit empty one,
// which clears it.
func TestCRUDHandler_UpdateProfile_OmittedAndClearedEK(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:0a"
	ctx := context.Background()
	cert := newEKCertPEMForWebserviceTest(t)
	leaf, err := entities.ParseEKCertPEM(cert)
	require.NoError(t, err)
	serial := leaf.SerialNumber.String()
	bound := entities.DeviceProfile{EKSerial: serial, MACAddress: mac, EKCert: cert}
	noSerial := entities.DeviceProfile{MACAddress: mac, EKCert: cert}
	armed := entities.DeviceProfile{EKFirstUse: true}

	for _, tc := range []struct {
		name     string
		stored   entities.DeviceProfile
		fields   map[string]any
		wantCert string
		firstUse bool
	}{
		{name: "omitted", stored: bound, wantCert: cert},
		{name: "null", stored: bound, fields: map[string]any{"ek_cert": nil}, wantCert: cert},
		{name: "the serial of the certificate again", stored: bound, fields: map[string]any{"ek_serial": serial}, wantCert: cert},
		{name: "the serial of the certificate for the first time", stored: noSerial, fields: map[string]any{"ek_serial": serial}, wantCert: cert},
		{name: "another serial", stored: bound, fields: map[string]any{"ek_serial": "99"}},
		{name: "another MAC", stored: bound, fields: map[string]any{"mac_address": "aa:bb:cc:dd:ee:0b"}},
		{name: "cleared", stored: bound, fields: map[string]any{"ek_cert": ""}},
		{name: "cleared with its serial", stored: bound, fields: map[string]any{"ek_cert": "", "ek_serial": serial}},
		{name: "armed and omitted", stored: armed, firstUse: true},
		{name: "armed and cleared", stored: armed, fields: map[string]any{"ek_first_use": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := quicbaas.NewMockStorage()
			require.NoError(t, storage.Start(ctx))
			profiles, err := devicepkg.NewProfileService(devicepkg.NewDatastore(storage, logging.DefaultLogger()))
			require.NoError(t, err)
			tc.stored.ID, tc.stored.Name, tc.stored.Role = 7, "bound", entities.DeviceRoleWorker
			require.NoError(t, profiles.Save(ctx, &tc.stored))
			handler := &CRUDHandler{
				logger:         logging.DefaultLogger(),
				responseWriter: &mockResponseWriter{},
				deviceService:  newMockDeviceService(),
				profileService: profiles,
			}
			body := map[string]any{"name": "bound", "role": "worker"}
			for field, value := range tc.fields {
				body[field] = value
			}
			raw, err := json.Marshal(body)
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/device/profiles/7", strings.NewReader(string(raw)))
			w := httptest.NewRecorder()
			handler.UpdateProfile(w, mux.SetURLVars(req, map[string]string{"id": "7"}))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			got, err := profiles.Get(ctx, 7)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCert, got.EKCert)
			assert.Equal(t, tc.firstUse, got.EKFirstUse)
			_, err = profiles.FindBoundProfile(ctx, &entities.Device{ID: 1, EKCert: cert})
			if tc.wantCert != "" {
				require.NoError(t, err)
				return
			}
			require.ErrorAs(t, err, new(devicepkg.ErrNoProfileForDevice))
		})
	}
}
