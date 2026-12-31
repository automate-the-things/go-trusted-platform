// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package initrd

import (
	"errors"
	"testing"
)

func TestCov964aErrorMessages(t *testing.T) {
	base := &MessageError{Msg: "exit status 1"}
	sentinel := &MessageError{Msg: "sentinel"}
	cause := &MessageError{Msg: "cause"}

	cases := []struct {
		name string
		err  error
		want string
	}{
		{"MessageError", &MessageError{Msg: "plain message"}, "plain message"},
		{"CommandError", &CommandError{Err: base, Output: "device busy"}, "exit status 1: device busy"},
		{"SentinelCauseError", &SentinelCauseError{Sentinel: sentinel, Cause: cause}, "sentinel: cause"},
		{"ResealNoSlotError", &ResealNoSlotError{DevicePath: "/dev/vda2"},
			"reseal: no TPM-PCR key slot configured for /dev/vda2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}

	if !errors.Is(&CommandError{Err: base, Output: "x"}, base) {
		t.Error("CommandError does not unwrap to its Err")
	}
	sce := &SentinelCauseError{Sentinel: sentinel, Cause: cause}
	if !errors.Is(sce, sentinel) {
		t.Error("SentinelCauseError does not match its Sentinel")
	}
	if !errors.Is(sce, cause) {
		t.Error("SentinelCauseError does not match its Cause")
	}
}
