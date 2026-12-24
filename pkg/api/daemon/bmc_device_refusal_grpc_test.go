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

package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestBMCToGRPCError_DeviceRefusals checks that an enroll or restore for a
// BMC host with no enrolled device answers FailedPrecondition and an ID
// that names no device answers NotFound, not Internal (review on PR #2830,
// finding 4).
func TestBMCToGRPCError_DeviceRefusals(t *testing.T) {
	svc := newTestService(&fakeBMCService{}, nil)
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"EnrollNoDevice", app.ErrBMCEnrollNoDevice{Host: "198.18.0.5"}, codes.FailedPrecondition},
		{"RestoreNoEnrolledDevice", fmt.Errorf("restore: %w", app.ErrBMCRestoreNoEnrolledDevice{Host: "198.18.0.5"}), codes.FailedPrecondition},
		{"DeviceLoad", app.ErrBMCEnrollDeviceLoad{DeviceID: 9, Cause: datastore.ErrRecordNotFound}, codes.NotFound},
		// A datastore fault is not a missing device.
		{"DeviceLoadStoreFault", app.ErrBMCEnrollDeviceLoad{DeviceID: 9, Cause: errors.New("datastore unavailable")}, codes.Internal},
		{"DeviceLoadWrappingNoEnrolled", app.ErrBMCEnrollDeviceLoad{DeviceID: 3, Cause: app.ErrBMCRestoreNoEnrolledDevice{Host: "198.18.0.5"}}, codes.FailedPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := statusCode(svc.toGRPCError("op", tc.err)); got != tc.want {
				t.Errorf("code = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBMCRestoreFactoryCert_RefusalCodes checks that the restore RPC answers
// the code of the restorer's error, not Internal for each one.
func TestBMCRestoreFactoryCert_RefusalCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"NoEnrolledDevice", app.ErrBMCEnrollDeviceLoad{DeviceID: 6, Cause: app.ErrBMCRestoreNoEnrolledDevice{Host: "198.18.0.5"}}, codes.FailedPrecondition},
		{"BMCUnreachable", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrConnectionFailed{Address: "198.18.0.5", Cause: errors.New("no route to host")}}, codes.Unavailable},
		{"RestoreUnsupported", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrUnsupportedOperation{Operation: "restore"}}, codes.Unimplemented},
		{"BackendWithoutRestore", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrFactoryRestoreUnsupported{Backend: bmc.CertBackendRedfish}}, codes.Unimplemented},
		{"CertDeleteNotAllowed", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrRedfishRequest{Method: "DELETE", Path: "/redfish/v1/Managers/1", StatusCode: 405}}, codes.Unimplemented},
		{"CertDeleteNotImplemented", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrRedfishRequest{Method: "DELETE", Path: "/redfish/v1/Managers/1", StatusCode: 501}}, codes.Unimplemented},
		{"CertDeleteFault", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrRedfishRequest{Method: "DELETE", Path: "/redfish/v1/Managers/1", StatusCode: 500}}, codes.Internal},
		{"ResetNotAllowed", app.ErrBMCRestoreCert{DeviceID: 6, Cause: bmc.ErrRedfishRequest{Method: "POST", Path: "/redfish/v1/Managers/1", StatusCode: 405}}, codes.Internal},
		{"NoCertRestorer", app.ErrBMCRestoreNoCertRestorer{DeviceID: 6}, codes.FailedPrecondition},
		{"DeviceNotFound", app.ErrBMCEnrollDeviceLoad{DeviceID: 6, Cause: datastore.ErrRecordNotFound}, codes.NotFound},
		{"DeviceSaveFault", app.ErrBMCEnrollDeviceSave{DeviceID: 6, Cause: errors.New("datastore unavailable")}, codes.Internal},
		{"RestoreFault", app.ErrBMCRestoreCert{DeviceID: 6, Cause: errors.New("unexpected reply")}, codes.Internal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestService(&fakeBMCService{}, nil)
			svc.SetRestorer(&fakeBMCRestorer{restoreErr: tc.err}, profileSvcWithBMCAccount(6))

			_, err := svc.RestoreFactoryCert(context.Background(), &platformv1.BMCRestoreRequest{ProfileId: 6})
			if got := statusCode(err); got != tc.want {
				t.Errorf("code = %v, want %v (%v)", got, tc.want, err)
			}
		})
	}
}
