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

package bmc

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

// This package cannot import pkg/app (import cycle), so writeBMCError
// matches the app's device refusals by their marker methods. These
// stand-ins carry the same markers as app.ErrBMCEnrollNoDevice,
// app.ErrBMCRestoreNoEnrolledDevice and app.ErrBMCEnrollDeviceLoad; pkg/app
// asserts its real types implement them.
type stubPreconditionErr struct{ msg string }

func (e stubPreconditionErr) Error() string               { return e.msg }
func (e stubPreconditionErr) BMCCallerPrecondition() bool { return true }

type stubDeviceNotFoundErr struct {
	cause error
	// fault marks a load that failed for a reason other than a missing
	// device, which the app's marker reports as not not-found.
	fault bool
}

func (e stubDeviceNotFoundErr) Error() string           { return "load device: " + e.cause.Error() }
func (e stubDeviceNotFoundErr) Unwrap() error           { return e.cause }
func (e stubDeviceNotFoundErr) BMCDeviceNotFound() bool { return !e.fault }

// TestBMCDeviceRefusal_HTTPStatus checks that an enroll or restore for a
// BMC host with no enrolled device answers 409, and an ID that names no
// device answers 404, not 500 (review on PR #2830, finding 4).
func TestBMCDeviceRefusal_HTTPStatus(t *testing.T) {
	deletePick := func(h RestHandler) http.HandlerFunc { return h.DeleteUser }
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"enroll_no_device", stubPreconditionErr{"bmc enroll: no device is enrolled at BMC host 192.0.2.5"}, http.StatusConflict},
		{"restore_no_enrolled_device", fmt.Errorf("restore: %w", stubPreconditionErr{"bmc restore: no device enrolled at 192.0.2.5"}), http.StatusConflict},
		{"device_load", stubDeviceNotFoundErr{cause: fmt.Errorf("device 9 not found")}, http.StatusNotFound},
		// A load that failed on a datastore fault is the server's error.
		{"device_load_store_fault", stubDeviceNotFoundErr{cause: fmt.Errorf("datastore unavailable"), fault: true}, http.StatusInternalServerError},
		// A load that failed because no device is enrolled at the host is the
		// precondition, not a missing ID.
		{"device_load_wrapping_precondition", stubDeviceNotFoundErr{cause: stubPreconditionErr{"no device enrolled"}}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &mockBMCService{deleteUserFn: func(context.Context, uint64, uint8) error { return tc.err }}
			rw := serveBMC(t, svc, http.MethodDelete, "/bmc/{profileID}/users/{slot}", "/bmc/5/users/2", "", deletePick)
			if rw.lastStatus != tc.want {
				t.Fatalf("status = %d, want %d", rw.lastStatus, tc.want)
			}
		})
	}
}
