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

package compute

import (
	"errors"
	"testing"
)

func TestErrorEquality(t *testing.T) {
	// Test that errors are sentinel values
	if !errors.Is(ErrInstanceNotFound, ErrInstanceNotFound) {
		t.Error("ErrInstanceNotFound should equal itself")
	}

	if errors.Is(ErrInstanceNotFound, ErrInstanceAlreadyExists) {
		t.Error("Different errors should not be equal")
	}
}

func TestErrorWrapping(t *testing.T) {
	// Test that our errors can be wrapped
	wrappedErr := errors.Join(ErrInstanceNotFound, errors.New("additional context"))
	if wrappedErr == nil {
		t.Error("Wrapped error should not be nil")
	}

	if !errors.Is(wrappedErr, ErrInstanceNotFound) {
		t.Error("Wrapped error should be detected by errors.Is")
	}
}

// An error without a cause prints its message, and a caller that walks the
// errors under it meets no nil one.
func TestErrors_WithoutACause(t *testing.T) {
	cause := errors.New("no space left")
	tests := []struct {
		name string
		err  error
		want string
		has  []error
	}{
		{"wrapped", &WrappedError{Msg: "create disk", Err: cause}, "create disk: no space left", []error{cause}},
		{"wrapped without a cause", &WrappedError{Msg: "create disk"}, "create disk", nil},
		{"sentinel and cause", &SentinelCauseError{Sentinel: ErrTimeout, Cause: cause}, "operation timeout: no space left", []error{ErrTimeout, cause}},
		{"sentinel without a cause", &SentinelCauseError{Sentinel: ErrTimeout}, "operation timeout", []error{ErrTimeout}},
		{"cause without a sentinel", &SentinelCauseError{Cause: cause}, "no space left", []error{cause}},
		{"neither", &SentinelCauseError{}, "unknown error", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
			for _, want := range tt.has {
				if !errors.Is(tt.err, want) {
					t.Errorf("errors.Is does not find %v", want)
				}
			}
			if errors.Is(tt.err, ErrInvalidState) {
				t.Error("errors.Is finds an error that is not there")
			}
			if many, ok := tt.err.(interface{ Unwrap() []error }); ok {
				under := many.Unwrap()
				if len(under) != len(tt.has) {
					t.Errorf("Unwrap() gives %d errors, want %d", len(under), len(tt.has))
				}
				for i, err := range under {
					if err == nil {
						t.Errorf("Unwrap()[%d] is nil", i)
					}
				}
			}
		})
	}
}
