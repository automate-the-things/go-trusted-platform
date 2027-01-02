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

package common

import (
	"errors"
	"testing"
)

// cov964Cause is a sentinel cause for wrapping assertions.
var cov964Cause = errors.New("cov964 cause")

// TestCov964TypedErrorMessagesAndUnwrap builds each typed error with and
// without a cause and asserts its message and its Unwrap result.
func TestCov964TypedErrorMessagesAndUnwrap(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantMsg   string
		wantCause error
	}{
		{
			name:    "message error has no cause",
			err:     &MessageError{Msg: "plain failure"},
			wantMsg: "plain failure",
		},
		{
			name:      "wrapped error joins message and cause",
			err:       &WrappedError{Msg: "context", Err: cov964Cause},
			wantMsg:   "context: cov964 cause",
			wantCause: cov964Cause,
		},
		{
			name:      "command output error appends the output",
			err:       &CommandOutputError{Msg: "mkfs failed", Err: cov964Cause, Detail: " (no space)"},
			wantMsg:   "mkfs failed: cov964 cause (no space)",
			wantCause: cov964Cause,
		},
		{
			name:      "malformed secret value with decode cause",
			err:       ErrMalformedSecretValue{Type: "string", Err: cov964Cause},
			wantMsg:   "stored secret value is not base64 text: cov964 cause",
			wantCause: cov964Cause,
		},
		{
			name:    "malformed secret value without cause names the type",
			err:     ErrMalformedSecretValue{Type: "int"},
			wantMsg: "stored secret value has unexpected type int",
		},
		{
			name:      "secret data encoding wraps cause",
			err:       ErrSecretDataEncoding{Err: cov964Cause},
			wantMsg:   "secret data cannot be encoded: cov964 cause",
			wantCause: cov964Cause,
		},
		{
			name:      "secret data decoding wraps cause",
			err:       ErrSecretDataDecoding{Err: cov964Cause},
			wantMsg:   "secret data cannot be decoded: cov964 cause",
			wantCause: cov964Cause,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.wantMsg {
				t.Fatalf("Error() = %q, want %q", got, tt.wantMsg)
			}
			if got := errors.Unwrap(tt.err); got != tt.wantCause {
				t.Fatalf("Unwrap() = %v, want %v", got, tt.wantCause)
			}
			if tt.wantCause != nil && !errors.Is(tt.err, tt.wantCause) {
				t.Fatalf("errors.Is(%v, cause) = false, want true", tt.err)
			}
		})
	}
}
