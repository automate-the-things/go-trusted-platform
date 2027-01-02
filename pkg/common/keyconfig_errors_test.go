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
	"strings"
	"testing"
)

// TestCov964ToKeyAttributesTypedErrors asserts that invalid key
// configuration returns the package's typed errors with readable messages
// and never echoes the configured password.
func TestCov964ToKeyAttributesTypedErrors(t *testing.T) {
	t.Run("invalid hash is a message error", func(t *testing.T) {
		kc := &KeyConfig{Hash: "MD-17", Password: cov964Secret}
		attrs, err := kc.ToKeyAttributes()
		if attrs != nil {
			t.Fatalf("attrs = %v, want nil", attrs)
		}
		var msgErr *MessageError
		if !errors.As(err, &msgErr) {
			t.Fatalf("error = %T, want *MessageError", err)
		}
		if err.Error() != "invalid hash algorithm: MD-17" {
			t.Fatalf("message = %q", err.Error())
		}
		if strings.Contains(err.Error(), cov964Secret) {
			t.Fatalf("message leaks the password: %q", err.Error())
		}
	})

	t.Run("invalid key algorithm is a wrapped error", func(t *testing.T) {
		kc := &KeyConfig{KeyAlgorithm: "not-an-algorithm", Password: cov964Secret}
		attrs, err := kc.ToKeyAttributes()
		if attrs != nil {
			t.Fatalf("attrs = %v, want nil", attrs)
		}
		var wrapped *WrappedError
		if !errors.As(err, &wrapped) {
			t.Fatalf("error = %T, want *WrappedError", err)
		}
		if wrapped.Unwrap() == nil {
			t.Fatal("Unwrap() = nil, want the parser's cause")
		}
		if !strings.HasPrefix(err.Error(), "invalid key algorithm: ") {
			t.Fatalf("message = %q", err.Error())
		}
		if strings.Contains(err.Error(), cov964Secret) {
			t.Fatalf("message leaks the password: %q", err.Error())
		}
	})
}
