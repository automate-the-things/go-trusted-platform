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

package deviceclass

import (
	"context"
	"errors"
	"fmt"
	"testing"

	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

func TestCode(t *testing.T) {
	assert.Equal(t, codes.OK, Code(nil))

	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"device ID", device.ErrInvalidDeviceID, codes.InvalidArgument},
		{"profile ID", device.ErrInvalidProfileID{}, codes.InvalidArgument},
		{"shared VLAN", device.ErrProfileVLANsNotDistinct{VLAN: 7}, codes.InvalidArgument},
		{"retired network", device.ErrRetiredNetworkKey{Field: "zone"}, codes.InvalidArgument},
		{"TLS name set and cleared", device.ErrTLSServerNameClearConflict{}, codes.InvalidArgument},
		{"DICE device ID", entities.ErrInvalidDICEDeviceID{Value: "not found"}, codes.InvalidArgument},
		{"firmware hash", entities.ErrInvalidGoldenFWHash{Value: "not found"}, codes.InvalidArgument},
		{"device class", entities.ErrInvalidDeviceClass{Value: "not found"}, codes.InvalidArgument},
		{"DAO miss", quicbaas.ErrNotFound{EntityType: "device", ID: 9}, codes.NotFound},
		{"DAO index miss", quicbaas.ErrNotFoundByIndex{EntityType: "device", IndexField: "Serial", Value: "x"}, codes.NotFound},
		{"datastore miss", datastore.ErrRecordNotFound, codes.NotFound},
		{"store miss", sdkerrors.NewNotFound("kv.Delete", "no such key"), codes.NotFound},
		{"network port not assignable", &device.WrappedError{Msg: "update", Err: device.ErrNetworkPortNotAssignable{NetworkPortID: "p"}}, codes.InvalidArgument},
		{"bound device identity", &device.WrappedError{Msg: "create", Err: boundIdentityRefusal(t)}, codes.InvalidArgument},
		{"taken serial", device.ErrDeviceSerialExists{Serial: "SN"}, codes.AlreadyExists},
		{"store conflict", sdkerrors.NewAlreadyExists("kv.Put", "key is taken"), codes.AlreadyExists},
		{"fault saying not found", errors.New("leader not found"), codes.Internal},
		{"fault saying failed to get", errors.New("failed to get page"), codes.Internal},
		{"fault saying invalid device ID", errors.New("invalid device ID"), codes.Internal},
		{"store refusal of the request", sdkerrors.NewInvalidInput("kv", "malformed"), codes.Internal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Code(tc.err))
			wrapped := fmt.Errorf("outer: %w", &device.WrappedError{Msg: "failed to get device", Err: tc.err})
			assert.Equal(t, tc.want, Code(wrapped))
		})
	}
}

// boundIdentityRefusal returns the device service's refusal of a create that
// names another serial for a device with a network port.
func boundIdentityRefusal(t *testing.T) error {
	t.Helper()
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	service, err := device.NewService(device.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, &entities.Device{ID: 1, Serial: "SN-1", NetworkPortID: "tap-1"}))
	err = service.Create(ctx, &entities.Device{ID: 1, Serial: "SN-2"})
	require.ErrorContains(t, err, "its serial cannot be changed by a request")
	return err
}
