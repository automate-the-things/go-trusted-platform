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
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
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
