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

package installer

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"
)

// FIDO2Unlock handles FIDO2 security key unlock for LUKS
// This follows the reference implementation pattern from build/iso/alpine/amd64/scripts/host/
type FIDO2Unlock struct {
	luksDevice string
	debug      bool

	// handler derives the key; nil opens the host's security key.
	handler fido2.Handler
}

// NewFIDO2Unlock creates a new FIDO2 unlock handler
func NewFIDO2Unlock(luksDevice string, debug bool) *FIDO2Unlock {
	return &FIDO2Unlock{
		luksDevice: luksDevice,
		debug:      debug,
	}
}

// GetTokenInfo retrieves FIDO2 token metadata from LUKS header using pure Go
func (f *FIDO2Unlock) GetTokenInfo() (*FIDO2Token, error) {
	// Read LUKS2 header and metadata
	_, metadata, err := luks2.ReadHeader(f.luksDevice)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to read LUKS header", Err: err}
	}

	// Search for FIDO2 token in metadata
	for _, luksToken := range metadata.Tokens {
		// Check if this is a FIDO2 token
		if luksToken.Type == "fido2-manual" && luksToken.FIDO2Credential != "" {
			return &FIDO2Token{
				Type:            luksToken.Type,
				Keyslots:        luksToken.Keyslots,
				FIDO2Credential: luksToken.FIDO2Credential,
				FIDO2Salt:       luksToken.FIDO2Salt,
				FIDO2RP:         luksToken.FIDO2RP,
				FIDO2UPRequired: luksToken.FIDO2UPRequired,
			}, nil
		}
	}

	return nil, &MessageError{Msg: "no FIDO2 token found in LUKS header"}
}

// DeriveKey derives the LUKS key from the credential, the salt and the relying
// party in token. The caller clears the key.
func (f *FIDO2Unlock) DeriveKey(ctx context.Context, token *FIDO2Token) ([]byte, error) {
	fmt.Println("Touch your security key to unlock...")
	return deriveFIDO2Key(ctx, f.handler, token)
}

// deriveFIDO2Key derives the key of a FIDO2 keyslot from its header token with
// the call platformd and the initrd use, so each opens what another enrolled.
// A nil handler opens the host's security key. The derivation asks for no user
// verification, which is also what boot tries first.
//
// The SDK call takes no context: when ctx ends first the caller gets its
// error, and a key derived after that is cleared.
func deriveFIDO2Key(ctx context.Context, handler fido2.Handler, token *FIDO2Token) ([]byte, error) {
	credentialID, err := decodeFIDO2Credential(token.FIDO2Credential)
	if err != nil || len(credentialID) == 0 {
		return nil, &FIDO2TokenInvalidError{Field: "credential"}
	}
	salt, err := base64.StdEncoding.DecodeString(token.FIDO2Salt)
	if err != nil || len(salt) == 0 {
		return nil, &FIDO2TokenInvalidError{Field: "salt"}
	}
	if token.FIDO2RP == "" {
		return nil, &FIDO2TokenInvalidError{Field: "relying party"}
	}

	if handler == nil {
		cfg := fido2.DefaultConfig
		handler, err = fido2.NewHandler(&cfg, fido2.NewDefaultEnumerator())
		if err != nil {
			return nil, &WrappedError{Msg: "failed to open the FIDO2 handler", Err: err}
		}
	}

	request := fido2.DefaultAuthenticationConfig(credentialID, salt)
	request.RelyingPartyID = token.FIDO2RP
	if deadline, ok := ctx.Deadline(); ok {
		request.Timeout = time.Until(deadline)
	}

	type derivation struct {
		key []byte
		err error
	}
	done := make(chan derivation)
	go func() {
		key, err := handler.UnlockWithKey(request)
		select {
		case done <- derivation{key: key, err: err}:
		case <-ctx.Done():
			clear(key)
		}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case d := <-done:
		if d.err != nil {
			return nil, &WrappedError{Msg: "failed to derive the FIDO2 key", Err: d.err}
		}
		return d.key, nil
	}
}

// decodeFIDO2Credential decodes a token's credential ID in the order the
// initrd does: platformd records hex or base64, the installer base64.
func decodeFIDO2Credential(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// Unlock opens the LUKS device using FIDO2 security key
func (f *FIDO2Unlock) Unlock(ctx context.Context, mappedName string) error {
	// Get token info
	token, err := f.GetTokenInfo()
	if err != nil {
		return err
	}

	if f.debug {
		fmt.Printf("Found FIDO2 token: RP=%s, keyslots=%v\n", token.FIDO2RP, token.Keyslots)
	}

	// Derive key
	key, err := f.DeriveKey(ctx, token)
	if err != nil {
		return err
	}
	defer clear(key)

	// Open LUKS device using pure Go
	if err := luks2.Unlock(f.luksDevice, key, mappedName); err != nil {
		return &WrappedError{Msg: "failed to open LUKS device", Err: err}
	}

	fmt.Printf("LUKS device unlocked successfully as /dev/mapper/%s\n", mappedName)
	return nil
}

// TestUnlock tests if the FIDO2 key can unlock the device without actually opening it
func (f *FIDO2Unlock) TestUnlock(ctx context.Context) error {
	// Get token info
	token, err := f.GetTokenInfo()
	if err != nil {
		return err
	}

	// Derive key
	key, err := f.DeriveKey(ctx, token)
	if err != nil {
		return err
	}
	defer clear(key)

	// Test passphrase by unlocking and immediately locking using pure Go
	testName := "fido2_unlock_test"

	// Clean up any existing test mapping
	if luks2.IsUnlocked(testName) {
		_ = luks2.Lock(testName)
	}

	// Try to unlock with the derived key
	if err := luks2.Unlock(f.luksDevice, key, testName); err != nil {
		return &WrappedError{Msg: "FIDO2 key test failed: the derived key did not open the device", Err: err}
	}

	// Immediately close the test mapping
	if err := luks2.Lock(testName); err != nil {
		fmt.Printf("Warning: failed to close test mapping: %v\n", err)
	}

	fmt.Println("FIDO2 unlock test passed successfully!")
	return nil
}
