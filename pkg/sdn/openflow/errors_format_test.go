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

package openflow

import (
	"bytes"
	"testing"
)

// TestOFError_Error tests the OFError.Error() method
func TestOFError_Error(t *testing.T) {
	tests := []struct {
		name     string
		errType  uint16
		errCode  uint16
		expected string
	}{
		// Hello Failed errors
		{
			name:     "hello failed - incompatible version",
			errType:  OFPETHelloFailed,
			errCode:  0,
			expected: "hello failed: incompatible version",
		},
		{
			name:     "hello failed - permissions error",
			errType:  OFPETHelloFailed,
			errCode:  1,
			expected: "hello failed: permissions error",
		},
		{
			name:     "hello failed - unknown",
			errType:  OFPETHelloFailed,
			errCode:  99,
			expected: "hello failed: unknown error",
		},

		// Bad Request errors
		{
			name:     "bad request - bad version",
			errType:  OFPETBadRequest,
			errCode:  0,
			expected: "bad request: bad version",
		},
		{
			name:     "bad request - bad type",
			errType:  OFPETBadRequest,
			errCode:  1,
			expected: "bad request: bad type",
		},
		{
			name:     "bad request - bad multipart",
			errType:  OFPETBadRequest,
			errCode:  2,
			expected: "bad request: bad multipart",
		},
		{
			name:     "bad request - bad experimenter",
			errType:  OFPETBadRequest,
			errCode:  3,
			expected: "bad request: bad experimenter",
		},
		{
			name:     "bad request - bad experimenter type",
			errType:  OFPETBadRequest,
			errCode:  4,
			expected: "bad request: bad experimenter type",
		},
		{
			name:     "bad request - permissions error",
			errType:  OFPETBadRequest,
			errCode:  5,
			expected: "bad request: permissions error",
		},
		{
			name:     "bad request - bad length",
			errType:  OFPETBadRequest,
			errCode:  6,
			expected: "bad request: bad length",
		},
		{
			name:     "bad request - buffer empty",
			errType:  OFPETBadRequest,
			errCode:  7,
			expected: "bad request: buffer empty",
		},
		{
			name:     "bad request - buffer unknown",
			errType:  OFPETBadRequest,
			errCode:  8,
			expected: "bad request: buffer unknown",
		},
		{
			name:     "bad request - bad table id",
			errType:  OFPETBadRequest,
			errCode:  9,
			expected: "bad request: bad table id",
		},
		{
			name:     "bad request - is slave",
			errType:  OFPETBadRequest,
			errCode:  10,
			expected: "bad request: is slave",
		},
		{
			name:     "bad request - bad port",
			errType:  OFPETBadRequest,
			errCode:  11,
			expected: "bad request: bad port",
		},
		{
			name:     "bad request - bad packet",
			errType:  OFPETBadRequest,
			errCode:  12,
			expected: "bad request: bad packet",
		},
		{
			name:     "bad request - multipart buffer overflow",
			errType:  OFPETBadRequest,
			errCode:  13,
			expected: "bad request: multipart buffer overflow",
		},
		{
			name:     "bad request - unknown",
			errType:  OFPETBadRequest,
			errCode:  99,
			expected: "bad request: unknown error",
		},

		// Bad Action errors
		{
			name:     "bad action - bad type",
			errType:  OFPETBadAction,
			errCode:  0,
			expected: "bad action: bad type",
		},
		{
			name:     "bad action - bad length",
			errType:  OFPETBadAction,
			errCode:  1,
			expected: "bad action: bad length",
		},
		{
			name:     "bad action - bad experimenter",
			errType:  OFPETBadAction,
			errCode:  2,
			expected: "bad action: bad experimenter",
		},
		{
			name:     "bad action - bad experimenter type",
			errType:  OFPETBadAction,
			errCode:  3,
			expected: "bad action: bad experimenter type",
		},
		{
			name:     "bad action - bad output port",
			errType:  OFPETBadAction,
			errCode:  4,
			expected: "bad action: bad output port",
		},
		{
			name:     "bad action - bad argument",
			errType:  OFPETBadAction,
			errCode:  5,
			expected: "bad action: bad argument",
		},
		{
			name:     "bad action - permissions error",
			errType:  OFPETBadAction,
			errCode:  6,
			expected: "bad action: permissions error",
		},
		{
			name:     "bad action - too many",
			errType:  OFPETBadAction,
			errCode:  7,
			expected: "bad action: too many",
		},
		{
			name:     "bad action - bad queue",
			errType:  OFPETBadAction,
			errCode:  8,
			expected: "bad action: bad queue",
		},
		{
			name:     "bad action - bad output group",
			errType:  OFPETBadAction,
			errCode:  9,
			expected: "bad action: bad output group",
		},
		{
			name:     "bad action - match inconsistent",
			errType:  OFPETBadAction,
			errCode:  10,
			expected: "bad action: match inconsistent",
		},
		{
			name:     "bad action - unsupported order",
			errType:  OFPETBadAction,
			errCode:  11,
			expected: "bad action: unsupported order",
		},
		{
			name:     "bad action - bad tag",
			errType:  OFPETBadAction,
			errCode:  12,
			expected: "bad action: bad tag",
		},
		{
			name:     "bad action - bad set type",
			errType:  OFPETBadAction,
			errCode:  13,
			expected: "bad action: bad set type",
		},
		{
			name:     "bad action - bad set length",
			errType:  OFPETBadAction,
			errCode:  14,
			expected: "bad action: bad set length",
		},
		{
			name:     "bad action - bad set argument",
			errType:  OFPETBadAction,
			errCode:  15,
			expected: "bad action: bad set argument",
		},
		{
			name:     "bad action - unknown",
			errType:  OFPETBadAction,
			errCode:  99,
			expected: "bad action: unknown error",
		},

		// Bad Instruction errors
		{
			name:     "bad instruction - unknown instruction",
			errType:  OFPETBadInstruction,
			errCode:  0,
			expected: "bad instruction: unknown instruction",
		},
		{
			name:     "bad instruction - unsupported instruction",
			errType:  OFPETBadInstruction,
			errCode:  1,
			expected: "bad instruction: unsupported instruction",
		},
		{
			name:     "bad instruction - bad table id",
			errType:  OFPETBadInstruction,
			errCode:  2,
			expected: "bad instruction: bad table id",
		},
		{
			name:     "bad instruction - unsupported metadata",
			errType:  OFPETBadInstruction,
			errCode:  3,
			expected: "bad instruction: unsupported metadata",
		},
		{
			name:     "bad instruction - unsupported metadata mask",
			errType:  OFPETBadInstruction,
			errCode:  4,
			expected: "bad instruction: unsupported metadata mask",
		},
		{
			name:     "bad instruction - bad experimenter",
			errType:  OFPETBadInstruction,
			errCode:  5,
			expected: "bad instruction: bad experimenter",
		},
		{
			name:     "bad instruction - bad experimenter type",
			errType:  OFPETBadInstruction,
			errCode:  6,
			expected: "bad instruction: bad experimenter type",
		},
		{
			name:     "bad instruction - bad length",
			errType:  OFPETBadInstruction,
			errCode:  7,
			expected: "bad instruction: bad length",
		},
		{
			name:     "bad instruction - permissions error",
			errType:  OFPETBadInstruction,
			errCode:  8,
			expected: "bad instruction: permissions error",
		},
		{
			name:     "bad instruction - unknown",
			errType:  OFPETBadInstruction,
			errCode:  99,
			expected: "bad instruction: unknown error",
		},

		// Bad Match errors
		{
			name:     "bad match - bad type",
			errType:  OFPETBadMatch,
			errCode:  0,
			expected: "bad match: bad type",
		},
		{
			name:     "bad match - bad length",
			errType:  OFPETBadMatch,
			errCode:  1,
			expected: "bad match: bad length",
		},
		{
			name:     "bad match - bad tag",
			errType:  OFPETBadMatch,
			errCode:  2,
			expected: "bad match: bad tag",
		},
		{
			name:     "bad match - bad dl addr mask",
			errType:  OFPETBadMatch,
			errCode:  3,
			expected: "bad match: bad dl addr mask",
		},
		{
			name:     "bad match - bad nw addr mask",
			errType:  OFPETBadMatch,
			errCode:  4,
			expected: "bad match: bad nw addr mask",
		},
		{
			name:     "bad match - bad wildcards",
			errType:  OFPETBadMatch,
			errCode:  5,
			expected: "bad match: bad wildcards",
		},
		{
			name:     "bad match - bad field",
			errType:  OFPETBadMatch,
			errCode:  6,
			expected: "bad match: bad field",
		},
		{
			name:     "bad match - bad value",
			errType:  OFPETBadMatch,
			errCode:  7,
			expected: "bad match: bad value",
		},
		{
			name:     "bad match - bad mask",
			errType:  OFPETBadMatch,
			errCode:  8,
			expected: "bad match: bad mask",
		},
		{
			name:     "bad match - bad prereq",
			errType:  OFPETBadMatch,
			errCode:  9,
			expected: "bad match: bad prereq",
		},
		{
			name:     "bad match - dup field",
			errType:  OFPETBadMatch,
			errCode:  10,
			expected: "bad match: dup field",
		},
		{
			name:     "bad match - permissions error",
			errType:  OFPETBadMatch,
			errCode:  11,
			expected: "bad match: permissions error",
		},
		{
			name:     "bad match - unknown",
			errType:  OFPETBadMatch,
			errCode:  99,
			expected: "bad match: unknown error",
		},

		// Flow Mod Failed errors
		{
			name:     "flow mod failed - unknown",
			errType:  OFPETFlowModFailed,
			errCode:  0,
			expected: "flow mod failed: unknown",
		},
		{
			name:     "flow mod failed - table full",
			errType:  OFPETFlowModFailed,
			errCode:  1,
			expected: "flow mod failed: table full",
		},
		{
			name:     "flow mod failed - bad table id",
			errType:  OFPETFlowModFailed,
			errCode:  2,
			expected: "flow mod failed: bad table id",
		},
		{
			name:     "flow mod failed - overlap",
			errType:  OFPETFlowModFailed,
			errCode:  3,
			expected: "flow mod failed: overlap",
		},
		{
			name:     "flow mod failed - permissions error",
			errType:  OFPETFlowModFailed,
			errCode:  4,
			expected: "flow mod failed: permissions error",
		},
		{
			name:     "flow mod failed - bad timeout",
			errType:  OFPETFlowModFailed,
			errCode:  5,
			expected: "flow mod failed: bad timeout",
		},
		{
			name:     "flow mod failed - bad command",
			errType:  OFPETFlowModFailed,
			errCode:  6,
			expected: "flow mod failed: bad command",
		},
		{
			name:     "flow mod failed - bad flags",
			errType:  OFPETFlowModFailed,
			errCode:  7,
			expected: "flow mod failed: bad flags",
		},
		{
			name:     "flow mod failed - unknown error",
			errType:  OFPETFlowModFailed,
			errCode:  99,
			expected: "flow mod failed: unknown error",
		},

		// Unknown error type
		{
			name:     "unknown error type",
			errType:  999,
			errCode:  0,
			expected: "unknown OpenFlow error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ofErr := &OFError{
				Type: tt.errType,
				Code: tt.errCode,
			}

			result := ofErr.Error()
			if result != tt.expected {
				t.Errorf("expected error %q, got %q", tt.expected, result)
			}
		})
	}
}

// TestOFError_WithData tests OFError with data field
func TestOFError_WithData(t *testing.T) {
	ofErr := &OFError{
		Type: OFPETBadRequest,
		Code: 0,
		Data: []byte{0x01, 0x02, 0x03, 0x04},
	}

	// Verify error message is still generated correctly
	errStr := ofErr.Error()
	expected := "bad request: bad version"
	if errStr != expected {
		t.Errorf("expected error %q, got %q", expected, errStr)
	}

	// Verify data is preserved
	if !bytes.Equal(ofErr.Data, []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Errorf("error data was modified")
	}
}

// TestFormatOFError tests the formatOFError function directly
func TestFormatOFError(t *testing.T) {
	tests := []struct {
		name     string
		errType  uint16
		errCode  uint16
		expected string
	}{
		{
			name:     "hello failed",
			errType:  OFPETHelloFailed,
			errCode:  0,
			expected: "hello failed: incompatible version",
		},
		{
			name:     "bad request",
			errType:  OFPETBadRequest,
			errCode:  0,
			expected: "bad request: bad version",
		},
		{
			name:     "bad action",
			errType:  OFPETBadAction,
			errCode:  0,
			expected: "bad action: bad type",
		},
		{
			name:     "bad instruction",
			errType:  OFPETBadInstruction,
			errCode:  0,
			expected: "bad instruction: unknown instruction",
		},
		{
			name:     "bad match",
			errType:  OFPETBadMatch,
			errCode:  0,
			expected: "bad match: bad type",
		},
		{
			name:     "flow mod failed",
			errType:  OFPETFlowModFailed,
			errCode:  0,
			expected: "flow mod failed: unknown",
		},
		{
			name:     "unknown error type",
			errType:  999,
			errCode:  0,
			expected: "unknown OpenFlow error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatOFError(tt.errType, tt.errCode)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

// TestErrorConstants tests that error constants are defined
// TestErrorConstants_Messages tests error messages
func TestErrorConstants_Messages(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		check func(string) bool
	}{
		{
			name: "ErrNotConnected",
			err:  ErrNotConnected,
			check: func(s string) bool {
				return s == "not connected to OpenFlow switch"
			},
		},
		{
			name: "ErrConnectionFailed",
			err:  ErrConnectionFailed,
			check: func(s string) bool {
				return s == "failed to connect to OpenFlow switch"
			},
		},
		{
			name: "ErrVersionMismatch",
			err:  ErrVersionMismatch,
			check: func(s string) bool {
				return s == "OpenFlow version mismatch"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := tt.err.Error()
			if !tt.check(msg) {
				t.Errorf("unexpected error message: %s", msg)
			}
		})
	}
}

// TestConstants_ErrorTypes tests error type constants
func TestConstants_ErrorTypes(t *testing.T) {
	tests := []struct {
		name  string
		value uint16
		want  uint16
	}{
		{"OFPETHelloFailed", OFPETHelloFailed, 0},
		{"OFPETBadRequest", OFPETBadRequest, 1},
		{"OFPETBadAction", OFPETBadAction, 2},
		{"OFPETBadInstruction", OFPETBadInstruction, 3},
		{"OFPETBadMatch", OFPETBadMatch, 4},
		{"OFPETFlowModFailed", OFPETFlowModFailed, 5},
		{"OFPETGroupModFailed", OFPETGroupModFailed, 6},
		{"OFPETPortModFailed", OFPETPortModFailed, 7},
		{"OFPETTableModFailed", OFPETTableModFailed, 8},
		{"OFPETQueueOpFailed", OFPETQueueOpFailed, 9},
		{"OFPETSwitchConfigFailed", OFPETSwitchConfigFailed, 10},
		{"OFPETRoleRequestFailed", OFPETRoleRequestFailed, 11},
		{"OFPETMeterModFailed", OFPETMeterModFailed, 12},
		{"OFPETTableFeaturesFailed", OFPETTableFeaturesFailed, 13},
		{"OFPETExperimenter", OFPETExperimenter, 65535},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, tt.value, tt.want)
			}
		})
	}
}
