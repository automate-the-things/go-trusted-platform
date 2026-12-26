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

package backends

import (
	"context"
	"errors"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	luks "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/luks"
)

// These tests cover the thin platform wiring around the canonical go-xkms
// TPM LUKS sealer (reached through the QuicBaaS SDK). The sealer's own
// behaviour — token encoding, PCR selection, and the simulator-backed
// seal/unseal round-trips — is tested upstream in go-xkms/pkg/luks.

func TestNewLUKSTPMHandler_NilTPM(t *testing.T) {
	if _, err := NewLUKSTPMHandler(nil, xkmsLUKSConfig()); !errors.Is(err, ErrLUKSTPMNoTransport) {
		t.Fatalf("expected ErrLUKSTPMNoTransport, got %v", err)
	}
}

// An interface holding a nil pointer is no TPM: the constructor refuses it
// and the backend option leaves the handler unset.
func TestNewLUKSTPMHandler_TypedNilTPM(t *testing.T) {
	var tpm *noTPM
	if _, err := NewLUKSTPMHandler(tpm, xkmsLUKSConfig()); !errors.Is(err, ErrLUKSTPMNoTransport) {
		t.Fatalf("expected ErrLUKSTPMNoTransport, got %v", err)
	}
	b := &LUKSBackend{}
	WithPlatformLUKSTPMHandler(tpm)(b)
	if b.tpm != nil {
		t.Fatal("a typed-nil TPM wired a handler")
	}
}

func TestNewLUKSTPMHandler_SatisfiesLUKSTPMHandler(t *testing.T) {
	h, err := NewLUKSTPMHandler(noTPM{}, xkmsLUKSConfig())
	if err != nil {
		t.Fatalf("construct handler: %v", err)
	}
	var _ LUKSTPMHandler = h
}

func TestLUKSTPMHandler_Seal_HandleRefused(t *testing.T) {
	h, err := NewLUKSTPMHandler(noTPM{}, xkmsLUKSConfig())
	if err != nil {
		t.Fatalf("construct handler: %v", err)
	}
	if _, _, err = h.Seal(context.Background(), "0x81000001", nil); !errors.Is(err, ErrLUKSTPMHandleNotSupported) {
		t.Fatalf("expected ErrLUKSTPMHandleNotSupported, got %v", err)
	}
}

func TestLUKSTPMHandler_Unseal_InvalidTokenJSON(t *testing.T) {
	h, err := NewLUKSTPMHandler(noTPM{}, xkmsLUKSConfig())
	if err != nil {
		t.Fatalf("construct handler: %v", err)
	}
	if _, err = h.UnsealPassphrase(context.Background(), []byte("not-json")); !errors.Is(err, ErrLUKSTPMInvalidToken) {
		t.Fatalf("expected ErrLUKSTPMInvalidToken, got %v", err)
	}
}

func TestDefaultLUKSTPMHandler_Unavailable(t *testing.T) {
	if _, err := defaultLUKSTPMHandler(nil); !errors.Is(err, ErrLUKSHardwareUnavailable) {
		t.Fatalf("expected ErrLUKSHardwareUnavailable, got %v", err)
	}
}

func xkmsLUKSConfig() luks.TPMSealerConfig { return luks.TPMSealerConfig{} }

// noTPM is a TPMSealUnsealer whose every method panics: the tests above
// never reach the TPM.
type noTPM struct {
	xkmssdk.TrustedPlatformModule
}
