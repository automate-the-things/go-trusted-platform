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

package ipsec

import (
	"errors"
	"testing"
)

func TestErrorMessages(t *testing.T) {
	cause := errors.New("boom")
	for _, tt := range []struct {
		err  error
		want string
	}{
		{&PeerError{Peer: addr(peer4), Op: "load-conn", Err: cause}, "ipsec: load-conn 198.51.100.30: boom"},
		{&OpError{Op: "xfrm install", Err: cause}, "ipsec: xfrm install: boom"},
		{&CommandError{Command: "load-conn", Err: cause}, "vici load-conn: boom"},
		{&CommandError{Command: "load-token", Reason: "no such key", Err: cause}, "vici load-token: boom: no such key"},
	} {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
		if !errors.Is(tt.err, cause) {
			t.Errorf("%T does not unwrap to its cause", tt.err)
		}
	}
}

func TestWrappingErrorMessages(t *testing.T) {
	cause := errors.New("boom")
	for _, tt := range []struct {
		err  error
		want string
	}{
		{&FloorError{Err: cause}, "ipsec: fail-closed floor not installed: boom"},
		{&SocketError{Path: "/run/charon.vici", Err: cause}, "ipsec: vici socket /run/charon.vici: boom"},
	} {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
		if !errors.Is(tt.err, cause) {
			t.Errorf("%T does not unwrap to its cause", tt.err)
		}
	}
}

func TestCloseErrorKeepsBothFailures(t *testing.T) {
	cause := errors.New("load failed")
	closeErr := errors.New("socket reset")
	err := &CloseError{Cause: cause, Err: closeErr}

	if got, want := err.Error(), "load failed (close: socket reset)"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Error("CloseError does not match its cause")
	}
	if !errors.Is(err, closeErr) {
		t.Error("CloseError does not match its close failure")
	}
	if errors.Is(err, errInjected) {
		t.Error("CloseError matches an unrelated error")
	}
}
