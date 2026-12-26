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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	luks "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/luks"
)

// The TPM LUKS passphrase sealer is owned by go-xkms (the stack's canonical
// home for all TPM 2.0 operations) and reached through the QuicBaaS SDK.
// Since go-xkms v0.49 the sealer drives a TrustedPlatformModule (its
// Seal/Unseal and SRK attributes) instead of opening a raw transport, and
// its parent (Platform SRK or Shared SRK) is fixed by configuration. This
// file adapts it to the narrow LUKSTPMHandler surface the LUKS backend uses.

// LUKS TPM handler errors, aliased from the canonical go-xkms surface so
// errors.Is works across the SDK boundary.
var (
	// ErrLUKSTPMNoTransport indicates no TPM was supplied to the handler.
	ErrLUKSTPMNoTransport = luks.ErrTPMNoTransport

	// ErrLUKSTPMPolicyFailed indicates the PCR policy digest could not be
	// computed. This is typically a bug in the requested PCR selection.
	ErrLUKSTPMPolicyFailed = luks.ErrTPMPolicyFailed

	// ErrLUKSTPMSealFailed indicates the underlying seal returned an error.
	ErrLUKSTPMSealFailed = luks.ErrTPMSealFailed

	// ErrLUKSTPMUnsealFailed indicates the unseal returned an error (most
	// commonly because current PCR state does not match the policy).
	ErrLUKSTPMUnsealFailed = luks.ErrTPMUnsealFailed

	// ErrLUKSTPMInvalidToken indicates the TPM LUKS token could not be
	// parsed.
	ErrLUKSTPMInvalidToken = luks.ErrTPMInvalidToken
)

// ErrLUKSTPMHandleNotSupported refuses a seal request that names a parent
// handle. Since go-xkms v0.49 the sealer's parent (Platform SRK or Shared
// SRK) is fixed by its configuration and takes no caller handle, so a
// handle is refused rather than silently ignored.
var ErrLUKSTPMHandleNotSupported = errors.New("luks backend: a tpm seal parent handle is not supported")

// LUKSTPMTokenType is the LUKS2 token type written for a Shared-SRK
// (systemd-tpm2 compatible) seal. Matches the value already routed by
// luksKeySlotTypeMap.
const LUKSTPMTokenType = luks.TPMTokenType

// LUKSTPMSealResult is the richer enrol output: the sealed passphrase and
// the token to persist in the LUKS2 header.
type LUKSTPMSealResult = luks.TPMSealResult

// LUKSTPMSealer adapts the go-xkms TPMSealer to LUKSTPMHandler.
type LUKSTPMSealer struct {
	sealer *luks.TPMSealer
}

// Compile-time assertion: the adapter satisfies the backend's handler
// interface.
var _ LUKSTPMHandler = (*LUKSTPMSealer)(nil)

// NewLUKSTPMHandler builds the TPM-backed LUKS passphrase sealer over tpm
// with cfg (its zero value seals under the Platform SRK). A nil tpm, or an
// interface holding a nil pointer, returns ErrLUKSTPMNoTransport so callers
// can leave the backend's TPM handler unset (the ErrLUKSTPMNotWired path).
func NewLUKSTPMHandler(tpm luks.TPMSealUnsealer, cfg luks.TPMSealerConfig) (*LUKSTPMSealer, error) {
	if isNilTPM(tpm) {
		return nil, ErrLUKSTPMNoTransport
	}
	sealer, err := luks.NewTPMSealer(tpm, cfg)
	if err != nil {
		return nil, err
	}
	return &LUKSTPMSealer{sealer: sealer}, nil
}

// isNilTPM reports whether tpm is nil or holds a nil pointer, which a plain
// comparison with nil does not see.
func isNilTPM(tpm luks.TPMSealUnsealer) bool {
	if tpm == nil {
		return true
	}
	v := reflect.ValueOf(tpm)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// Seal seals a fresh passphrase to pcrs and returns a heap copy of it (the
// backend clears it after use) with the LUKS2 token JSON. The parent is the
// sealer's configured SRK; go-xkms v0.49 no longer takes a caller handle,
// so a non-empty handle is refused rather than silently ignored.
func (s *LUKSTPMSealer) Seal(ctx context.Context, handle string, pcrs []int32) ([]byte, []byte, error) {
	if handle != "" {
		return nil, nil, fmt.Errorf("%w: a seal handle (%q) was given; the parent is %s", ErrLUKSTPMHandleNotSupported, handle, s.sealer.Parent())
	}
	res, err := s.sealer.SealPassphrase(ctx, pcrs)
	if err != nil {
		return nil, nil, err
	}
	if res == nil || res.Passphrase == nil || res.Token == nil {
		return nil, nil, fmt.Errorf("%w: sealer returned an incomplete result", ErrLUKSTPMSealFailed)
	}
	defer res.Passphrase.Destroy()
	passphrase := append([]byte(nil), res.Passphrase.Bytes()...)
	tokenJSON, err := json.Marshal(res.Token)
	if err != nil {
		clearBytes(passphrase)
		return nil, nil, errors.Join(ErrLUKSTPMSealFailed, err)
	}
	return passphrase, tokenJSON, nil
}

// UnsealPassphrase recovers the passphrase sealed into tokenJSON.
func (s *LUKSTPMSealer) UnsealPassphrase(ctx context.Context, tokenJSON []byte) ([]byte, error) {
	token, err := decodeLUKSTPMToken(tokenJSON)
	if err != nil {
		return nil, err
	}
	return s.sealer.UnsealPassphrase(ctx, token)
}

// decodeLUKSTPMToken parses a LUKS2 TPM token, answering
// ErrLUKSTPMInvalidToken for anything that is not one.
func decodeLUKSTPMToken(tokenJSON []byte) (*luks2.Token, error) {
	var token luks2.Token
	if err := json.Unmarshal(tokenJSON, &token); err != nil {
		return nil, errors.Join(ErrLUKSTPMInvalidToken, err)
	}
	return &token, nil
}

// WithPlatformLUKSTPMHandler wires the TPM sealing handler on the platform's
// TPM, so `luks enroll-tpm` seals a keyslot passphrase the initrd TPM
// strategies unseal at boot (unattended unlock). The passphrase is sealed
// under the Shared SRK, which writes the systemd-tpm2 token type
// (LUKSTPMTokenType) the initrd reads. A nil TPM leaves the handler unset;
// a handler set earlier is kept.
func WithPlatformLUKSTPMHandler(tpm luks.TPMSealUnsealer) LUKSBackendOption {
	return func(b *LUKSBackend) {
		if b.tpm != nil {
			return
		}
		if tpm == nil {
			if b.logger != nil {
				b.logger.Debug("luks tpm handler unwired: no platform tpm")
			}
			return
		}
		h, err := NewLUKSTPMHandler(tpm, luks.TPMSealerConfig{Parent: luks.SealParentSSRK})
		if err != nil || h == nil {
			if b.logger != nil && err != nil {
				b.logger.Debug("luks tpm handler unavailable", "err", err.Error())
			}
			return
		}
		b.tpm = h
	}
}
