package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// storedProfileProvider reads and updates profiles through the real service,
// with a step between the read of a tool and its write.
type storedProfileProvider struct {
	*deviceProfileStubProvider
	service  *device.ProfileService
	afterGet func()
}

func (p *storedProfileProvider) DeviceProfileGet(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	profile, err := p.service.Get(ctx, id)
	if p.afterGet != nil {
		p.afterGet()
	}
	return profile, err
}

func (p *storedProfileProvider) DeviceProfileUpdate(ctx context.Context, profile *entities.DeviceProfile, opts ...device.ProfileUpdateOption) (*entities.DeviceProfile, error) {
	return profile, p.service.Update(ctx, profile, opts...)
}

// TestDeviceProfileUpdate_BindingFollowsTheArguments proves that the tool takes
// the device binding from its arguments, never from the record it read: that
// record may be old, and its serial names the former device.
func TestDeviceProfileUpdate_BindingFollowsTheArguments(t *testing.T) {
	const macA, macB = "aa:bb:cc:dd:ee:0a", "aa:bb:cc:dd:ee:0b"
	ctx := context.Background()
	certA, certB := newMCPTestEKCertPEM(t), newMCPTestEKCertPEM(t)
	leafA, err := entities.ParseEKCertPEM(certA)
	require.NoError(t, err)
	leafB, err := entities.ParseEKCertPEM(certB)
	require.NoError(t, err)
	serialA, serialB := leafA.SerialNumber.String(), leafB.SerialNumber.String()

	cases := []struct {
		name     string
		stored   entities.DeviceProfile
		args     map[string]interface{}
		assign   []string
		wantCert string
	}{
		{name: "a MAC of another device ends the binding",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			args:   map[string]interface{}{"id": 7, "mac_address": macB}},
		{name: "a name change keeps it",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			args:   map[string]interface{}{"id": 7, "name": "renamed"}, wantCert: certA},
		{name: "an assignment after the read is kept",
			stored: entities.DeviceProfile{EKSerial: serialA, MACAddress: macA, EKCert: certA},
			args:   map[string]interface{}{"id": 7, "name": "renamed"},
			assign: []string{serialB, macB, ""}},
		{name: "a prestage after the read is kept",
			stored: entities.DeviceProfile{EKFirstUse: true},
			args:   map[string]interface{}{"id": 7, "name": "renamed"},
			assign: []string{serialB, macB, certB}, wantCert: certB},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storage := quicbaas.NewMockStorage()
			require.NoError(t, storage.Start(ctx))
			service, err := device.NewProfileService(device.NewDatastore(storage, logging.DefaultLogger()))
			require.NoError(t, err)
			tc.stored.ID, tc.stored.Name, tc.stored.Role = 7, "bound", entities.DeviceRoleWorker
			require.NoError(t, service.Save(ctx, &tc.stored))
			provider := &storedProfileProvider{deviceProfileStubProvider: newDeviceProfileStubProvider(), service: service}
			if tc.assign != nil {
				provider.afterGet = func() {
					require.NoError(t, service.AssignToDeviceWithEK(ctx, 7, tc.assign[0], tc.assign[1], tc.assign[2]))
				}
			}
			registry := NewToolRegistry(&struct {
				*mockServiceProvider
				*storedProfileProvider
			}{newMockServiceProvider(), provider}, newTestLogger())

			_, err = registry.ExecuteTool(ctx, "profile_update_by_id", tc.args)
			require.NoError(t, err)

			got, err := service.Get(ctx, 7)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCert, got.EKCert)
			assert.False(t, got.EKFirstUse)
			_, err = service.FindBoundProfile(ctx, &entities.Device{ID: 1, EKCert: certA})
			if tc.wantCert == certA {
				require.NoError(t, err)
				return
			}
			require.ErrorAs(t, err, new(device.ErrNoProfileForDevice), "device A must not fetch the profile")
		})
	}
}
