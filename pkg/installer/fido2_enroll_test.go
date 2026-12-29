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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	storageluks "github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

func TestNewFIDO2Enrollment(t *testing.T) {
	t.Run("nil config", func(t *testing.T) {
		_, err := NewFIDO2Enrollment(nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "config is required")
	})

	t.Run("valid config with defaults", func(t *testing.T) {
		config := &FIDO2EnrollmentConfig{
			LUKSDevice:     "/dev/vda2",
			LUKSPassphrase: "test-password",
		}

		enrollment, err := NewFIDO2Enrollment(config)
		require.NoError(t, err)
		assert.NotNil(t, enrollment)

		// Check defaults were applied
		assert.Equal(t, 3, config.TargetKeyslot)
		assert.Equal(t, "luks-alpine", config.RelyingPartyID)
		assert.Equal(t, "luks-user", config.UserName)
	})

	t.Run("valid config with custom values", func(t *testing.T) {
		config := &FIDO2EnrollmentConfig{
			LUKSDevice:     "/dev/sda2",
			LUKSPassphrase: "my-password",
			TargetKeyslot:  4,
			RelyingPartyID: "custom-rp",
			UserName:       "custom-user",
		}

		enrollment, err := NewFIDO2Enrollment(config)
		require.NoError(t, err)
		assert.NotNil(t, enrollment)

		// Custom values should be preserved
		assert.Equal(t, 4, config.TargetKeyslot)
		assert.Equal(t, "custom-rp", config.RelyingPartyID)
		assert.Equal(t, "custom-user", config.UserName)
	})
}

func TestRandomRead(t *testing.T) {
	t.Run("read random bytes", func(t *testing.T) {
		buf := make([]byte, 32)
		n, err := randomRead(buf)
		require.NoError(t, err)
		assert.Equal(t, 32, n)

		// Check that buffer was filled (not all zeros)
		allZeros := true
		for _, b := range buf {
			if b != 0 {
				allZeros = false
				break
			}
		}
		assert.False(t, allZeros, "buffer should contain non-zero bytes")
	})

	t.Run("different reads produce different results", func(t *testing.T) {
		buf1 := make([]byte, 32)
		buf2 := make([]byte, 32)

		_, err := randomRead(buf1)
		require.NoError(t, err)

		_, err = randomRead(buf2)
		require.NoError(t, err)

		// Buffers should be different (extremely unlikely to be same)
		assert.NotEqual(t, buf1, buf2)
	})
}

func TestMin(t *testing.T) {
	tests := []struct {
		a, b, expected int
	}{
		{1, 2, 1},
		{2, 1, 1},
		{0, 0, 0},
		{-1, 1, -1},
		{100, 50, 50},
	}

	for _, tt := range tests {
		result := min(tt.a, tt.b)
		assert.Equal(t, tt.expected, result)
	}
}

func TestDetectFIDO2Device(t *testing.T) {
	t.Run("no fido2 tools available", func(t *testing.T) {
		// This test will pass on systems without fido2-token
		// The function should gracefully return empty string
		device, err := DetectFIDO2Device()
		require.NoError(t, err)
		// Either empty (no tools) or actual device path
		_ = device // Just check no panic/error
	})
}

func TestIsFIDO2Available(t *testing.T) {
	t.Run("check availability", func(t *testing.T) {
		// This should not panic or error
		available := IsFIDO2Available()
		// Result depends on system configuration
		_ = available
	})
}

// testAuthenticator models a CTAP2 hmac-secret authenticator: the secret
// depends on the device, the credential, the salt, the relying party and
// whether user verification was asked, so an unlock that rebuilds any of them
// differently derives a different key.
type testAuthenticator struct {
	fido2.Handler

	device       string
	credentialID []byte
	requests     []*fido2.AuthenticationConfig
}

func (a *testAuthenticator) UnlockWithKey(cfg *fido2.AuthenticationConfig) ([]byte, error) {
	a.requests = append(a.requests, cfg)
	if !bytes.Equal(cfg.CredentialID, a.credentialID) || len(cfg.Salt) == 0 {
		return nil, &MessageError{Msg: "authenticator: unknown credential or no salt"}
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte(a.device), cfg.CredentialID, cfg.Salt, []byte(cfg.RelyingPartyID)} {
		h.Write(part)
	}
	if cfg.RequireUserVerification {
		h.Write([]byte{1})
	}
	return h.Sum(nil), nil
}

// keyCheckingLUKS is the boot LUKS handler with Open replaced by a check that
// the key opens the volume: device-mapper is not available in a unit test,
// the header and the token area are real.
type keyCheckingLUKS struct {
	*storageluks.CryptsetupHandler
	openedSlot int
}

func (l *keyCheckingLUKS) Open(_ context.Context, device, _ string, key []byte, opts *storageluks.OpenOptions) error {
	if opts == nil || opts.KeySlot == nil {
		return &MessageError{Msg: "boot opened without naming a keyslot"}
	}
	if err := luks2.TestKey(device, key); err != nil {
		return err
	}
	l.openedSlot = *opts.KeySlot
	return nil
}

const testVolumePassphrase = "volume-passphrase"

// newTestVolume formats a sparse file as a LUKS2 volume whose keyslot 0 opens
// with testVolumePassphrase. Header I/O needs no block device.
func newTestVolume(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "volume.img")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Truncate(path, 32<<20))
	require.NoError(t, luks2.Format(luks2.FormatOptions{
		Device:        path,
		Passphrase:    []byte(testVolumePassphrase),
		KDFType:       "pbkdf2",
		PBKDFIterTime: 1,
	}))
	return path
}

// newTestEnrollment returns an enrollment of device that derives with auth.
func newTestEnrollment(t *testing.T, device string, auth *testAuthenticator) *FIDO2Enrollment {
	t.Helper()
	enrollment, err := NewFIDO2Enrollment(&FIDO2EnrollmentConfig{
		LUKSDevice:     device,
		LUKSPassphrase: testVolumePassphrase,
		FIPSMode:       true,
	})
	require.NoError(t, err)
	enrollment.handler = auth
	return enrollment
}

// enrollTestCredential enrolls the credential of auth on enrollment's volume.
func enrollTestCredential(enrollment *FIDO2Enrollment, auth *testAuthenticator) error {
	return enrollment.enrollWithCredentialID(context.Background(),
		base64.StdEncoding.EncodeToString(auth.credentialID),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
}

// keyslotIDs returns the occupied keyslots of device.
func keyslotIDs(t *testing.T, device string) []int {
	t.Helper()
	slots, err := luks2.ListKeyslots(device)
	require.NoError(t, err)
	ids := make([]int, 0, len(slots))
	for _, slot := range slots {
		ids = append(ids, slot.ID)
	}
	return ids
}

// TestFIDO2Enrollment_UnlocksAtBoot opens a keyslot the installer enrolled
// with the initrd's FIDO2 strategy, from the header's token alone.
func TestFIDO2Enrollment_UnlocksAtBoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	device := newTestVolume(t)
	auth := &testAuthenticator{device: "first", credentialID: []byte("installer-enrolled-credential-01")}
	enrollment := newTestEnrollment(t, device, auth)
	require.NoError(t, enrollTestCredential(enrollment, auth))
	assert.ElementsMatch(t, []int{0, 3}, keyslotIDs(t, device))

	cryptsetup, err := storageluks.NewCryptsetupHandlerImpl(storageluks.DefaultConfig(), nil)
	require.NoError(t, err)
	boot := &keyCheckingLUKS{CryptsetupHandler: cryptsetup, openedSlot: -1}
	unlock := func(key *testAuthenticator) error {
		strategy := initrd.NewFIDO2Strategy(&initrd.Platform{
			LUKS:   boot,
			FIDO2:  key,
			Config: &initrd.Config{RootDevice: device},
		}, logging.DefaultLogger())
		// The boot configuration names no FIDO2 slot: only the token does.
		volume := &storageluks.VolumeConfig{DevicePath: device, MappingName: "root"}
		require.True(t, strategy.CanUnlock(ctx, volume))
		return strategy.Unlock(ctx, volume)
	}

	other := &testAuthenticator{device: "second", credentialID: auth.credentialID}
	require.Error(t, unlock(other), "another authenticator opened the volume")
	assert.Equal(t, -1, boot.openedSlot)

	auth.requests = nil
	require.NoError(t, unlock(auth))
	assert.Equal(t, 3, boot.openedSlot)
	assert.Len(t, auth.requests, 1, "boot needed more than one touch")
}

// TestFIDO2Enrollment_TokenWriteFailureRemovesKeyslot checks that a keyslot
// whose token cannot be written is removed and the enrollment fails.
func TestFIDO2Enrollment_TokenWriteFailureRemovesKeyslot(t *testing.T) {
	t.Parallel()
	t.Run("no free token slot", func(t *testing.T) {
		t.Parallel()
		device := newTestVolume(t)
		for id := range luks2.MaxTokenSlots {
			require.NoError(t, luks2.ImportToken(device, id, &luks2.Token{Type: "filler", Keyslots: []string{}}))
		}
		auth := &testAuthenticator{device: "first", credentialID: []byte("credential")}
		requireKeyslotRemoved(t, device, enrollTestCredential(newTestEnrollment(t, device, auth), auth))
	})

	t.Run("token larger than the metadata area", func(t *testing.T) {
		t.Parallel()
		device := newTestVolume(t)
		auth := &testAuthenticator{device: "first", credentialID: bytes.Repeat([]byte("c"), 16<<10)}
		err := enrollTestCredential(newTestEnrollment(t, device, auth), auth)
		requireKeyslotRemoved(t, device, err)
		assert.ErrorIs(t, err, luks2.ErrMetadataTooLarge)
	})
}

// requireKeyslotRemoved checks that err reports a failed token write and that
// device has only the keyslot it was formatted with, which still opens it.
func requireKeyslotRemoved(t *testing.T, device string, err error) {
	t.Helper()
	var tokenErr *FIDO2TokenWriteError
	require.ErrorAs(t, err, &tokenErr)
	assert.Equal(t, 3, tokenErr.Keyslot)
	assert.NoError(t, tokenErr.RollbackErr)
	assert.Equal(t, []int{0}, keyslotIDs(t, device))
	assert.NoError(t, luks2.TestKey(device, []byte(testVolumePassphrase)))
}
