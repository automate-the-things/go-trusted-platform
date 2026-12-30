// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const testAttestCertPEM = "-----BEGIN CERTIFICATE-----\nenrolled-iak\n-----END CERTIFICATE-----\n"

// newRealDeviceService builds the production device service over the
// in-memory storage mock, so the round trip below exercises the service's
// server-owned-field preservation rather than a test double's.
func newRealDeviceService(t *testing.T) *device.Service {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	svc, err := device.NewService(device.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	return svc
}

// TestDeviceGRPCService_Conversions_CarryAttestCert pins that the pb↔entity
// conversions behind gRPC, Unix and QUIC carry the attestation certificate in
// both directions (#404).
func TestDeviceGRPCService_Conversions_CarryAttestCert(t *testing.T) {
	svc := NewDeviceGRPCService(newMockDeviceService(), newMockProfileService(), nil)

	entity := svc.pbToDevice(&platformv1.Device{Id: 1, AttestPub: "pub", AttestCert: testAttestCertPEM})
	require.NotNil(t, entity)
	assert.Equal(t, testAttestCertPEM, entity.AttestCert)

	pb := svc.deviceToPb(&entities.Device{ID: 1, AttestPub: "pub", AttestCert: testAttestCertPEM})
	require.NotNil(t, pb)
	assert.Equal(t, testAttestCertPEM, pb.GetAttestCert())
}

// TestDeviceTransports_NetworkPortIsNotAssignable: gRPC and QUIC answer an
// invalid argument to a create or update that names another network port, and
// the stored record keeps its own.
func TestDeviceTransports_NetworkPortIsNotAssignable(t *testing.T) {
	ctx := context.Background()
	devices := newRealDeviceService(t)
	require.NoError(t, devices.Save(ctx, &entities.Device{ID: 1, Serial: "SN-1", Model: "old", NetworkPortID: "tap-1"}))
	before, err := devices.Get(ctx, 1)
	require.NoError(t, err)

	svc := NewDeviceGRPCService(devices, newMockProfileService(), nil)
	quic := newTestQUICServiceHandler(logging.DefaultLogger(),
		WithQUICDeviceService(devices), WithQUICDeviceProfileService(newMockProfileService()))

	create := &platformv1.CreateDeviceRequest{Device: &platformv1.Device{Serial: "SN-2", NetworkPortId: "tap-9"}}
	update := &platformv1.UpdateDeviceRequest{Device: &platformv1.Device{Id: 1, Model: "new", NetworkPortId: "tap-9"}}

	_, err = svc.CreateDevice(ctx, create)
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)
	_, err = svc.UpdateDevice(ctx, update)
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)
	assert.Equal(t, quicwire.StatusInvalidArgument,
		quic.HandleRequest(ctx, encodeQUICRequest(t, quicwire.OpDeviceRegister, create)).Status)
	assert.Equal(t, quicwire.StatusInvalidArgument,
		quic.HandleRequest(ctx, encodeQUICRequest(t, quicwire.OpDeviceUpdate, update)).Status)

	count, err := devices.Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count, "a refused create stores nothing")
	after, err := devices.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused update changes nothing")

	update.Device.NetworkPortId = "tap-1"
	_, err = svc.UpdateDevice(ctx, update)
	require.NoError(t, err)
	after, err = devices.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "new", after.Model)
	assert.Equal(t, "tap-1", after.NetworkPortID)
}

// TestDeviceTransports_BoundIdentityIsNotReplaced: gRPC and QUIC answer an
// invalid argument to a create onto a device with a network port that names
// another serial, and the stored record stays as it was.
func TestDeviceTransports_BoundIdentityIsNotReplaced(t *testing.T) {
	ctx := context.Background()
	devices := newRealDeviceService(t)
	require.NoError(t, devices.Save(ctx, &entities.Device{ID: 1, Serial: "SN-1", EKCert: "ek-1", NetworkPortID: "tap-1"}))
	before, err := devices.Get(ctx, 1)
	require.NoError(t, err)

	create := &platformv1.CreateDeviceRequest{Device: &platformv1.Device{Id: 1, Serial: "SN-2"}}
	_, err = NewDeviceGRPCService(devices, newMockProfileService(), nil).CreateDevice(ctx, create)
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "err = %v", err)
	quic := newTestQUICServiceHandler(logging.DefaultLogger(),
		WithQUICDeviceService(devices), WithQUICDeviceProfileService(newMockProfileService()))
	assert.Equal(t, quicwire.StatusInvalidArgument,
		quic.HandleRequest(ctx, encodeQUICRequest(t, quicwire.OpDeviceRegister, create)).Status)

	after, err := devices.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// rebindingDevices records a newer network port and lifecycle state right after
// a read, as an activation and a suspension between a handler's read and its
// update do.
type rebindingDevices struct {
	*device.Service
	port string
}

func (r *rebindingDevices) Get(ctx context.Context, id uint64) (*entities.Device, error) {
	read, err := r.Service.Get(ctx, id)
	if err != nil || r.port == "" {
		return read, err
	}
	newer := *read
	newer.NetworkPortID = r.port
	newer.State, newer.StateReason = entities.DeviceStateSuspended, "operator"
	r.port = ""
	return read, r.Save(ctx, &newer)
}

// TestDeviceMCPTools_NetworkPort drives the device tools over the production
// device service: a register or an update that names another port is refused
// and changes nothing, and an update that names none keeps the newest.
func TestDeviceMCPTools_NetworkPort(t *testing.T) {
	ctx := context.Background()
	devices := &rebindingDevices{Service: newRealDeviceService(t)}
	require.NoError(t, devices.Save(ctx, &entities.Device{
		ID: 1, Serial: "SN-1", Model: "old", NetworkPortID: "tap-1",
		State: entities.DeviceStateActivated, StateReason: "activated",
	}))
	tools := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{DeviceService: devices}), logging.DefaultLogger())
	before, err := devices.Get(ctx, 1)
	require.NoError(t, err)

	for _, refused := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"device_register", map[string]interface{}{"serial": "SN-2", "network_port_id": "tap-9"}},
		{"device_update", map[string]interface{}{"device_id": "1", "model": "new", "network_port_id": "tap-9"}},
		{"device_update", map[string]interface{}{"device_id": "1", "model": "new", "serial": "SN-2"}},
	} {
		_, err := tools.ExecuteTool(ctx, refused.tool, refused.args)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "%s %v: err = %v", refused.tool, refused.args, err)
	}
	count, err := devices.Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count, "a refused register stores nothing")
	after, err := devices.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused update changes nothing")

	_, err = tools.ExecuteTool(ctx, "device_update", map[string]interface{}{"device_id": "1", "model": "new", "network_port_id": "tap-1"})
	require.NoError(t, err)

	devices.port = "tap-2"
	_, err = tools.ExecuteTool(ctx, "device_update", map[string]interface{}{"device_id": "1", "model": "newer"})
	require.NoError(t, err)
	after, err = devices.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "newer", after.Model)
	assert.Equal(t, "tap-2", after.NetworkPortID)
	assert.Equal(t, entities.DeviceStateSuspended, after.State)
	assert.Equal(t, "operator", after.StateReason)
}

// createFailure is a device service whose create fails with err.
type createFailure struct {
	*device.Service
	err error
}

func (c createFailure) Create(context.Context, *entities.Device) error { return c.err }

// TestDeviceMCPTools_RegisterFailureKeepsItsCause: a failure that is not about
// the device's values reaches the MCP client as it came, whatever its text.
func TestDeviceMCPTools_RegisterFailureKeepsItsCause(t *testing.T) {
	unavailable := &device.WrappedError{Msg: "failed to save device", Err: status.Error(codes.Unavailable, "no leader")}
	storageErr := errors.New("shard 3 not found")
	for _, tc := range []struct {
		name  string
		err   error
		cause error
		code  codes.Code
	}{
		{"a wrapped gRPC status", unavailable, unavailable.Err, codes.Unavailable},
		{"a storage error that says not found", &device.WrappedError{Msg: "failed to save device", Err: storageErr}, storageErr, codes.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{
				DeviceService: createFailure{Service: newRealDeviceService(t), err: tc.err},
			}), logging.DefaultLogger())
			_, err := tools.ExecuteTool(context.Background(), "device_register", map[string]interface{}{"serial": "SN-1"})
			assert.ErrorIs(t, err, tc.cause)
			assert.Equal(t, tc.code, status.Code(err))
		})
	}
}

// TestDeviceGRPCService_Conversions_EmptyAttestCert proves an absent
// certificate stays absent: the conversions never invent one.
func TestDeviceGRPCService_Conversions_EmptyAttestCert(t *testing.T) {
	svc := NewDeviceGRPCService(newMockDeviceService(), newMockProfileService(), nil)
	assert.Empty(t, svc.pbToDevice(&platformv1.Device{Id: 1}).AttestCert)
	assert.Empty(t, svc.deviceToPb(&entities.Device{ID: 1}).GetAttestCert())
}

// TestDeviceGRPCService_AttestCert_SurvivesUpdateWithoutIt is the transport
// round trip the issue asks for: register with a certificate, read it back,
// update without naming it, read it back again. The shared gRPC service is
// what Unix and QUIC dispatch to, so one round trip covers all three.
func TestDeviceGRPCService_AttestCert_SurvivesUpdateWithoutIt(t *testing.T) {
	ctx := context.Background()
	svc := NewDeviceGRPCService(newRealDeviceService(t), newMockProfileService(), nil)

	created, err := svc.CreateDevice(ctx, &platformv1.CreateDeviceRequest{Device: &platformv1.Device{
		Id: 4040, Serial: "SN-4040", Model: "X10SDV", AttestPub: "pub", AttestCert: testAttestCertPEM,
	}})
	require.NoError(t, err)
	assert.Equal(t, testAttestCertPEM, created.GetDevice().GetAttestCert())

	got, err := svc.GetDevice(ctx, &platformv1.GetDeviceRequest{Id: 4040})
	require.NoError(t, err)
	assert.Equal(t, testAttestCertPEM, got.GetDevice().GetAttestCert(), "the certificate must be readable after registration")

	// A dashboard-shaped update names only the editable identity fields.
	updated, err := svc.UpdateDevice(ctx, &platformv1.UpdateDeviceRequest{Device: &platformv1.Device{
		Id: 4040, Serial: "SN-4040", Model: "X10SDV-TP8F",
	}})
	require.NoError(t, err)
	assert.Equal(t, "X10SDV-TP8F", updated.GetDevice().GetModel())
	assert.Equal(t, testAttestCertPEM, updated.GetDevice().GetAttestCert(), "the update response must report the preserved certificate")

	again, err := svc.GetDevice(ctx, &platformv1.GetDeviceRequest{Id: 4040})
	require.NoError(t, err)
	assert.Equal(t, testAttestCertPEM, again.GetDevice().GetAttestCert(), "an update that omits attest_cert must not erase the trust anchor")
	assert.Equal(t, "pub", again.GetDevice().GetAttestPub())
}
