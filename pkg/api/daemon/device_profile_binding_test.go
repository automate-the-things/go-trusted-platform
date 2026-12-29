package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestDeviceGRPCService_UpdateProfile_OmittedEKCert proves that an update
// without a certificate keeps the stored one, also when it repeats the
// certificate's own serial, and that one which names another device drops it.
func TestDeviceGRPCService_UpdateProfile_OmittedEKCert(t *testing.T) {
	const macA, macB = "aa:bb:cc:dd:ee:0a", "aa:bb:cc:dd:ee:0b"
	ctx := context.Background()
	cert := newEKCertPEMForTest(t)
	leaf, err := entities.ParseEKCertPEM(cert)
	require.NoError(t, err)
	serial := leaf.SerialNumber.String()

	for _, tc := range []struct {
		name, storedSerial, serial, mac string
		kept                            bool
	}{
		{name: "nothing of the binding", storedSerial: serial, kept: true},
		{name: "the serial again", storedSerial: serial, serial: serial, kept: true},
		{name: "the serial for the first time", serial: serial, kept: true},
		{name: "the serial and the MAC again", storedSerial: serial, serial: serial, mac: macA, kept: true},
		{name: "another serial", storedSerial: serial, serial: "99"},
		{name: "another MAC", storedSerial: serial, mac: macB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := newRealProfileService(t)
			require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 7, Name: "bound",
				Role: entities.DeviceRoleWorker, EKSerial: tc.storedSerial, MACAddress: macA, EKCert: cert}))
			svc := NewDeviceGRPCService(newMockDeviceService(), profiles, nil)

			_, err := svc.UpdateProfile(ctx, &platformv1.UpdateProfileRequest{Profile: &platformv1.DeviceProfile{
				Id: 7, Name: "bound", Role: platformv1.DeviceRole_DEVICE_ROLE_WORKER, EkSerial: tc.serial, MacAddress: tc.mac}})
			require.NoError(t, err)

			_, err = profiles.FindBoundProfile(ctx, &entities.Device{ID: 1, EKCert: cert})
			if tc.kept {
				require.NoError(t, err)
				return
			}
			require.ErrorAs(t, err, new(device.ErrNoProfileForDevice))
		})
	}
}

// TestDeviceQuoteVerifier_BaselineCaptureKeepsTheCurrentBinding proves that a
// capture which read the profile before an assignment does not undo it.
func TestDeviceQuoteVerifier_BaselineCaptureKeepsTheCurrentBinding(t *testing.T) {
	ctx := context.Background()
	f := newQuoteFixture(t)
	v := f.verifier(t)
	profiles := newRealProfileService(t)
	v.profiles = profiles
	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 7, Name: "bound", Role: entities.DeviceRoleWorker,
		EKSerial: "1", EKCert: newEKCertPEMForTest(t)}))
	read, err := profiles.Get(ctx, 7)
	require.NoError(t, err)
	require.NoError(t, profiles.AssignToDeviceWithEK(ctx, 7, "2", "", ""))

	captured, reason := v.captureBaseline(ctx, f.device, read, goldenPCRs(), f.now)
	require.NotNil(t, captured, reason)

	got, err := profiles.Get(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, "2", got.EKSerial)
	assert.Empty(t, got.EKCert)
	require.NotNil(t, got.PCRBaseline)
	assert.Equal(t, goldenPCRs(), got.PCRBaseline.Values)
}
