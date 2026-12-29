package rest

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// readHookProfiles is the profile service with a step between the read of a
// handler and its write.
type readHookProfiles struct {
	*device.ProfileService
	afterGet func()
}

func (p *readHookProfiles) Get(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	profile, err := p.ProfileService.Get(ctx, id)
	if hook := p.afterGet; hook != nil {
		p.afterGet = nil
		hook()
	}
	return profile, err
}

// TestHandleUpdateProfile_BindingFollowsTheRequest proves that an update takes
// the device binding from the fields its body carries, never from the record the
// handler read: that record may be old, and its serial names the former device.
func TestHandleUpdateProfile_BindingFollowsTheRequest(t *testing.T) {
	const macA, macB = "aa:bb:cc:dd:ee:0a", "aa:bb:cc:dd:ee:0b"
	ctx := context.Background()
	certA, certB := newEKCertPEMForRESTTest(t), newEKCertPEMForRESTTest(t)
	leafA, err := entities.ParseEKCertPEM(certA)
	require.NoError(t, err)
	leafB, err := entities.ParseEKCertPEM(certB)
	require.NoError(t, err)
	serialA, serialB := leafA.SerialNumber.String(), leafB.SerialNumber.String()
	deviceA := &entities.Device{ID: 1, EKCert: certA}

	cases := []struct {
		name       string
		stored     entities.DeviceProfile
		body       map[string]any
		afterGet   func(t *testing.T, profiles *device.ProfileService)
		wantCert   string
		wantSerial string
		firstUse   bool
	}{
		{name: "a MAC of another device ends the binding",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			body:   map[string]any{"mac_address": macB}, wantSerial: serialA},
		{name: "a name change keeps it",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			body:   map[string]any{"name": "renamed"}, wantCert: certA, wantSerial: serialA},
		{name: "an assignment after the read is kept",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			body:   map[string]any{"name": "renamed"},
			afterGet: func(t *testing.T, profiles *device.ProfileService) {
				require.NoError(t, profiles.AssignToDeviceWithEK(ctx, 7, serialB, macB, ""))
			}, wantSerial: serialB},
		{name: "a prestage after the read is kept",
			stored: entities.DeviceProfile{EKFirstUse: true},
			body:   map[string]any{"name": "renamed"},
			afterGet: func(t *testing.T, profiles *device.ProfileService) {
				require.NoError(t, profiles.AssignToDeviceWithEK(ctx, 7, serialB, macB, certB))
			}, wantCert: certB, wantSerial: serialB},
		{name: "an armed profile stays armed",
			stored: entities.DeviceProfile{EKFirstUse: true},
			body:   map[string]any{"name": "renamed"}, firstUse: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, profiles := setupDeviceClassHandler(t)
			hooked := &readHookProfiles{ProfileService: profiles}
			_, router := setupDeviceTestHandlerWithInterfaces(newMockDeviceService(), hooked)
			tc.stored.ID, tc.stored.Name, tc.stored.Role = 7, "bound", entities.DeviceRoleWorker
			require.NoError(t, profiles.Save(ctx, &tc.stored))
			if tc.afterGet != nil {
				hooked.afterGet = func() { tc.afterGet(t, profiles) }
			}

			restProfileCall(t, router, http.MethodPut, deviceClassProfilesPath+"/7", tc.body, http.StatusOK)

			got, err := profiles.Get(ctx, 7)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCert, got.EKCert)
			assert.Equal(t, tc.wantSerial, got.EKSerial)
			assert.Equal(t, tc.firstUse, got.EKFirstUse)
			_, err = profiles.FindBoundProfile(ctx, deviceA)
			if tc.wantCert == certA {
				require.NoError(t, err)
				return
			}
			require.ErrorAs(t, err, new(device.ErrNoProfileForDevice), "device A must not fetch the profile")
		})
	}
}
