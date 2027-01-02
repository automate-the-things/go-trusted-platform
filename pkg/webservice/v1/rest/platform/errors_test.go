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

package platform

import (
	"errors"
	"strings"
	"testing"
)

func TestErrServiceNotFound(t *testing.T) {
	err := ErrServiceNotFound{ServiceName: "test-service"}
	msg := err.Error()

	if !strings.Contains(msg, "test-service") {
		t.Errorf("expected error message to contain service name, got: %s", msg)
	}
	if !strings.Contains(msg, "not found") {
		t.Errorf("expected error message to contain 'not found', got: %s", msg)
	}
}

func TestErrHealthRegistryNotConfigured(t *testing.T) {
	err := ErrHealthRegistryNotConfigured{}
	msg := err.Error()

	if !strings.Contains(msg, "health registry") {
		t.Errorf("expected error message to contain 'health registry', got: %s", msg)
	}
	if !strings.Contains(msg, "not configured") {
		t.Errorf("expected error message to contain 'not configured', got: %s", msg)
	}
}

func TestErrServiceRegistryNotConfigured(t *testing.T) {
	err := ErrServiceRegistryNotConfigured{}
	msg := err.Error()

	if !strings.Contains(msg, "service registry") {
		t.Errorf("expected error message to contain 'service registry', got: %s", msg)
	}
	if !strings.Contains(msg, "not configured") {
		t.Errorf("expected error message to contain 'not configured', got: %s", msg)
	}
}

func TestErrDaemonConfigNotConfigured(t *testing.T) {
	err := ErrDaemonConfigNotConfigured{}
	msg := err.Error()

	if !strings.Contains(msg, "daemon config") {
		t.Errorf("expected error message to contain 'daemon config', got: %s", msg)
	}
	if !strings.Contains(msg, "not configured") {
		t.Errorf("expected error message to contain 'not configured', got: %s", msg)
	}
}

// errStoreBroken is the typed failure the in-memory snapshot store
// returns when a test asks it to fail with something other than
// "not found".
type errStoreBroken struct{}

func (errStoreBroken) Error() string { return "snapshot store broken" }

func TestWrappedError_UnwrapReachesCause(t *testing.T) {
	cause := errStoreBroken{}
	err := error(&WrappedError{Msg: "invalid since", Err: cause})
	var target errStoreBroken
	if !errors.As(err, &target) {
		t.Fatal("errors.As did not reach the wrapped cause")
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is did not match the wrapped cause")
	}
}
