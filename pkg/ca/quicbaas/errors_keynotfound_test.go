// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL v3) - see LICENSE file
// 2. Commercial License - contact licensing@automatethethings.com
//
// See the LICENSE file for full license terms.

package caquicbaas

import (
	"errors"
	"testing"

	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
)

// go-xkms generates a missing CA key only when the lookup error is the
// backend key-not-found sentinel (#2735); without the match InitCA fails
// closed on a fresh platform.
func TestErrKeyNotFound_IsTheBackendSentinel(t *testing.T) {
	err := error(ErrKeyNotFound{KeyID: "ca.root.root.rsa", Cause: errors.New("NOT_FOUND")})
	if !errors.Is(err, xkmsbackend.ErrKeyNotFound) {
		t.Fatalf("errors.Is(%v, backend ErrKeyNotFound) = false", err)
	}
	wrapped := ErrOperationFailed{Operation: "getPublicKey", Cause: ErrKeyNotFound{KeyID: "k"}}
	if !errors.Is(wrapped, xkmsbackend.ErrKeyNotFound) {
		t.Fatalf("errors.Is(%v, backend ErrKeyNotFound) = false", wrapped)
	}
	if errors.Is(ErrOperationFailed{Operation: "x", Cause: errors.New("io")}, xkmsbackend.ErrKeyNotFound) {
		t.Fatal("a non-not-found failure matched the backend ErrKeyNotFound")
	}
}
