package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	passwordTestProfileID = uint64(2414)
	passwordTestValue     = "bmc-test-value"
)

func passwordTestProfilePb() *platformv1.DeviceProfile {
	return &platformv1.DeviceProfile{
		Id: passwordTestProfileID, Name: "node-01", Role: platformv1.DeviceRole_DEVICE_ROLE_WORKER,
		Bmc: &platformv1.BMCConfig{
			Address: "bmc.example.com", Port: 443, Username: "operator", Password: passwordTestValue,
			Protocol: string(entities.BMCProtocolRedfish),
		},
	}
}

// assertPasswordLeftOut verifies a reply names the controller and its account
// but not the password.
func assertPasswordLeftOut(t *testing.T, profile *platformv1.DeviceProfile) {
	t.Helper()
	require.NotNil(t, profile.GetBmc())
	assert.Equal(t, "bmc.example.com", profile.GetBmc().GetAddress())
	assert.Equal(t, "operator", profile.GetBmc().GetUsername())
	assert.Empty(t, profile.GetBmc().GetPassword())
}

// assertPasswordStored verifies leaving the password out of a reply did not
// remove it from the stored profile.
func assertPasswordStored(t *testing.T, svcs realTemplateServices) {
	t.Helper()
	stored, err := svcs.profiles.Get(context.Background(), passwordTestProfileID)
	require.NoError(t, err)
	require.NotNil(t, stored.BMC)
	assert.Equal(t, passwordTestValue, stored.BMC.Password)
}

func TestProfileReplies_LeaveOutBMCPassword_GRPC(t *testing.T) {
	ctx := context.Background()
	svcs := newRealTemplateServices(t)
	svc := NewDeviceGRPCService(nil, svcs.profiles, logging.DefaultLogger().Slog())

	created, err := svc.CreateProfile(ctx, &platformv1.CreateProfileRequest{Profile: passwordTestProfilePb()})
	require.NoError(t, err)
	assertPasswordLeftOut(t, created.GetProfile())
	assertPasswordStored(t, svcs)

	updated, err := svc.UpdateProfile(ctx, &platformv1.UpdateProfileRequest{Profile: passwordTestProfilePb()})
	require.NoError(t, err)
	assertPasswordLeftOut(t, updated.GetProfile())
	assertPasswordStored(t, svcs)

	got, err := svc.GetProfile(ctx, &platformv1.GetProfileRequest{Id: passwordTestProfileID})
	require.NoError(t, err)
	assertPasswordLeftOut(t, got.GetProfile())
}

// TestProfileReplies_UpdateFromReplyKeepsPassword_GRPC sends a reply back as
// an update: the password the reply left out is still stored.
func TestProfileReplies_UpdateFromReplyKeepsPassword_GRPC(t *testing.T) {
	ctx := context.Background()
	svcs := newRealTemplateServices(t)
	svc := NewDeviceGRPCService(nil, svcs.profiles, logging.DefaultLogger().Slog())
	created, err := svc.CreateProfile(ctx, &platformv1.CreateProfileRequest{Profile: passwordTestProfilePb()})
	require.NoError(t, err)

	edited := created.GetProfile()
	edited.Zone = "rack-2"
	_, err = svc.UpdateProfile(ctx, &platformv1.UpdateProfileRequest{Profile: edited})
	require.NoError(t, err)
	assertPasswordStored(t, svcs)
}

func TestProfileReplies_LeaveOutBMCPassword_QUIC(t *testing.T) {
	svcs := newRealTemplateServices(t)
	handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()))
	handler.SetDeviceProfileService(svcs.profiles)

	call := func(opcode byte, req, resp any) {
		t.Helper()
		payload, err := quicwire.EncodePayload(req)
		require.NoError(t, err)
		reply := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: opcode, Payload: payload})
		require.Equal(t, byte(quicwire.StatusOK), reply.Status, "%s", reply.Payload)
		require.NoError(t, quicwire.DecodePayload(reply.Payload, resp))
	}

	var created platformv1.CreateProfileResponse
	call(quicwire.OpDeviceCreateProfile, &platformv1.CreateProfileRequest{Profile: passwordTestProfilePb()}, &created)
	assertPasswordLeftOut(t, created.GetProfile())
	assertPasswordStored(t, svcs)

	var got platformv1.GetProfileResponse
	call(quicwire.OpDeviceGetProfile, &platformv1.GetProfileRequest{Id: passwordTestProfileID}, &got)
	assertPasswordLeftOut(t, got.GetProfile())
}

// TestProvisioningSession_LeavesOutBMCPassword verifies the profile inside a
// provisioning session carries no password, and the session keeps its own.
func TestProvisioningSession_LeavesOutBMCPassword(t *testing.T) {
	svc := NewConfigDeliveryGRPCService(nil, logging.DefaultLogger().Slog())
	profile := &entities.DeviceProfile{
		ID: passwordTestProfileID, Name: "node-01",
		BMC: &entities.BMCConfig{
			Address: "bmc.example.com", Port: 443, Username: "operator", Password: passwordTestValue,
			Protocol: entities.BMCProtocolRedfish,
		},
	}

	session := svc.sessionToPb(&configdelivery.Session{ID: "session-1", Profile: profile})

	assertPasswordLeftOut(t, session.GetProfile())
	assert.Equal(t, passwordTestValue, profile.BMC.Password)
}
