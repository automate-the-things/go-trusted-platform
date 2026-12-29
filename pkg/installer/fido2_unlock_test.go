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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"
)

func TestNewFIDO2Unlock(t *testing.T) {
	t.Run("create unlock handler", func(t *testing.T) {
		unlock := NewFIDO2Unlock("/dev/vda2", true)
		assert.NotNil(t, unlock)
		assert.Equal(t, "/dev/vda2", unlock.luksDevice)
		assert.True(t, unlock.debug)
	})

	t.Run("create without debug", func(t *testing.T) {
		unlock := NewFIDO2Unlock("/dev/sda2", false)
		assert.NotNil(t, unlock)
		assert.Equal(t, "/dev/sda2", unlock.luksDevice)
		assert.False(t, unlock.debug)
	})
}

func TestFIDO2Unlock_GetTokenInfo(t *testing.T) {
	t.Run("no FIDO2 token in device", func(t *testing.T) {
		unlock := NewFIDO2Unlock("/dev/null", false)
		token, err := unlock.GetTokenInfo()
		// Should fail because /dev/null is not a LUKS device
		assert.Error(t, err)
		assert.Nil(t, token)
	})

	t.Run("invalid LUKS device", func(t *testing.T) {
		unlock := NewFIDO2Unlock("/nonexistent/device", false)
		token, err := unlock.GetTokenInfo()
		// Should fail because device doesn't exist
		assert.Error(t, err)
		assert.Nil(t, token)
		assert.Contains(t, err.Error(), "failed to read LUKS header")
	})
}

// TestFIDO2Unlock_DerivesTheEnrolledKey derives the unlock key from the
// header's token and opens the enrolled keyslot with it.
func TestFIDO2Unlock_DerivesTheEnrolledKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	device := newTestVolume(t)
	auth := &testAuthenticator{device: "first", credentialID: []byte("installer-enrolled-credential-01")}
	require.NoError(t, enrollTestCredential(newTestEnrollment(t, device, auth), auth))

	unlock := NewFIDO2Unlock(device, false)
	unlock.handler = auth
	token, err := unlock.GetTokenInfo()
	require.NoError(t, err)
	key, err := unlock.DeriveKey(ctx, token)
	require.NoError(t, err)
	require.NoError(t, luks2.TestKey(device, key), "the derived key does not open the volume")

	require.Len(t, auth.requests, 2)
	enrolled, unlocked := auth.requests[0], auth.requests[1]
	assert.Equal(t, "luks-alpine", unlocked.RelyingPartyID)
	assert.Equal(t, enrolled.RelyingPartyID, unlocked.RelyingPartyID)
	assert.Equal(t, enrolled.CredentialID, unlocked.CredentialID)
	assert.Equal(t, enrolled.Salt, unlocked.Salt)

	unlock.handler = &testAuthenticator{device: "second", credentialID: auth.credentialID}
	key, err = unlock.DeriveKey(ctx, token)
	require.NoError(t, err)
	assert.Error(t, luks2.TestKey(device, key), "another authenticator's key opens the volume")
}

// TestFIDO2Unlock_RefusesIncompleteToken checks that a token without a usable
// credential, salt or relying party asks for no touch.
func TestFIDO2Unlock_RefusesIncompleteToken(t *testing.T) {
	t.Parallel()
	encoded := base64.StdEncoding.EncodeToString([]byte("some bytes"))
	tests := []struct {
		name  string
		token *FIDO2Token
	}{
		{"no credential", &FIDO2Token{FIDO2Salt: encoded, FIDO2RP: "rp"}},
		{"credential not encoded", &FIDO2Token{FIDO2Credential: "!", FIDO2Salt: encoded, FIDO2RP: "rp"}},
		{"no salt", &FIDO2Token{FIDO2Credential: encoded, FIDO2RP: "rp"}},
		{"salt not encoded", &FIDO2Token{FIDO2Credential: encoded, FIDO2Salt: "!", FIDO2RP: "rp"}},
		{"no relying party", &FIDO2Token{FIDO2Credential: encoded, FIDO2Salt: encoded}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := &testAuthenticator{credentialID: []byte("some bytes")}
			unlock := NewFIDO2Unlock("/dev/null", false)
			unlock.handler = auth
			_, err := unlock.DeriveKey(context.Background(), tt.token)
			var tokenErr *FIDO2TokenInvalidError
			require.ErrorAs(t, err, &tokenErr)
			assert.Empty(t, auth.requests)
		})
	}
}

// blockedAuthenticator is never touched until release is closed.
type blockedAuthenticator struct {
	fido2.Handler
	release chan struct{}
}

func (a *blockedAuthenticator) UnlockWithKey(*fido2.AuthenticationConfig) ([]byte, error) {
	<-a.release
	return make([]byte, 32), nil
}

// TestFIDO2Unlock_CancelledWhileWaitingForTouch checks that the caller gets
// its context's error while the authenticator still waits.
func TestFIDO2Unlock_CancelledWhileWaitingForTouch(t *testing.T) {
	t.Parallel()
	auth := &blockedAuthenticator{release: make(chan struct{})}
	defer close(auth.release)
	encoded := base64.StdEncoding.EncodeToString([]byte("some bytes"))
	unlock := NewFIDO2Unlock("/dev/null", false)
	unlock.handler = auth
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := unlock.DeriveKey(ctx, &FIDO2Token{FIDO2Credential: encoded, FIDO2Salt: encoded, FIDO2RP: "rp"})
	require.ErrorIs(t, err, context.Canceled)
}
