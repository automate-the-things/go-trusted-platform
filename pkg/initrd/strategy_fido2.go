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

package initrd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

const (
	// fido2RelyingPartyID is the relying party of every initrd FIDO2 enrolment.
	fido2RelyingPartyID = "luks-root"

	// fido2SaltSize is the hmac-secret salt length when the enrolment returns none.
	fido2SaltSize = 32

	// fido2DefaultTimeout bounds a touch when the config sets no unlock timeout.
	fido2DefaultTimeout = 30 * time.Second
)

// FIDO2Strategy unlocks using FIDO2 hardware security key
type FIDO2Strategy struct {
	platform *Platform
	logger   *logging.Logger
	priority int
}

// NewFIDO2Strategy creates a new FIDO2 unlock strategy
func NewFIDO2Strategy(platform *Platform, logger *logging.Logger) *FIDO2Strategy {
	return &FIDO2Strategy{
		platform: platform,
		logger:   logger,
		priority: 3, // Third priority - requires user presence
	}
}

// Name returns the strategy name
func (s *FIDO2Strategy) Name() string {
	return "FIDO2"
}

// Priority returns the execution priority
func (s *FIDO2Strategy) Priority() int {
	return s.priority
}

// CanUnlock checks if this strategy can unlock the volume
func (s *FIDO2Strategy) CanUnlock(ctx context.Context, volume *luks.VolumeConfig) bool {
	// Check if FIDO2 handler is available
	if s.platform.FIDO2 == nil {
		s.logger.Debug("FIDO2: Handler not available")
		return false
	}

	// A FIDO2 slot is one a FIDO2 token in the header names or one the
	// configuration names.
	if len(s.fido2Slots(ctx, volume)) > 0 {
		return true
	}

	s.logger.Debug("FIDO2: No FIDO2 key slot in the header or the configuration")
	return false
}

// Unlock attempts to unlock the volume using FIDO2
// fido2Slots lists the keyslots to try: first every keyslot a FIDO2 token in
// the header names, in token order, then any FIDO2 slot the configuration
// names that no token covers. The header comes first because the boot
// configuration numbers its slots by fallback position, while platformd
// and the installer put a FIDO2 keyslot wherever the header had room.
func (s *FIDO2Strategy) fido2Slots(ctx context.Context, volume *luks.VolumeConfig) []luks.KeySlot {
	var slots []luks.KeySlot
	seen := map[int]bool{}
	if tokens, ok := s.platform.LUKS.(luks.TokenHandler); ok {
		all, err := tokens.TokenList(ctx, volume.DevicePath)
		if err != nil {
			s.logger.Warnf("FIDO2: reading LUKS2 tokens of %s: %v", volume.DevicePath, err)
		}
		ids := make([]int, 0, len(all))
		for id := range all {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		for _, id := range ids {
			token := all[id]
			if !isFIDO2Token(token) {
				continue
			}
			for _, ks := range token.Keyslots {
				idx, err := strconv.Atoi(ks)
				if err != nil || idx < 0 || seen[idx] {
					continue
				}
				seen[idx] = true
				slots = append(slots, luks.KeySlot{Index: idx, Type: luks.UnlockFIDO2})
			}
		}
	}
	for _, slot := range volume.KeySlots {
		if slot.Type == luks.UnlockFIDO2 && !seen[slot.Index] {
			seen[slot.Index] = true
			slots = append(slots, slot)
		}
	}
	return slots
}

// isFIDO2Token reports whether a header token carries a FIDO2 credential:
// the initrd writes type "fido2", platformd and the installer write
// "fido2-manual", and systemd-cryptenroll writes "systemd-fido2". All share
// the fido2-credential and fido2-salt fields.
func isFIDO2Token(token *luks.Token) bool {
	return token != nil && token.FIDO2Credential != ""
}

func (s *FIDO2Strategy) Unlock(ctx context.Context, volume *luks.VolumeConfig) error {
	s.logger.Infof("Attempting FIDO2 unlock for %s", volume.DevicePath)

	for _, slot := range s.fido2Slots(ctx, volume) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		s.logger.Debugf("Trying FIDO2 slot %d", slot.Index)
		s.logger.Info("Please touch your security key...")

		// Load the credential and salt recorded in the slot's LUKS2 token
		authConfig, err := s.loadAuthConfig(ctx, volume.DevicePath, slot)
		if err != nil {
			s.logger.Warnf("Failed to load auth config for slot %d: %v", slot.Index, err)
			continue
		}

		if s.openSlot(ctx, volume, slot, authConfig) {
			return nil
		}
		if s.slotMayNeedUV(ctx, volume.DevicePath, slot) {
			s.logger.Info("Retrying with user verification: touch your security key again...")
			authConfig.RequireUserVerification = true
			if s.openSlot(ctx, volume, slot, authConfig) {
				return nil
			}
		}
	}

	return &MessageError{Msg: "all FIDO2 slots failed"}
}

// openSlot derives the slot's key with the authenticator and opens the volume
// with it. The derived key is zeroised before it returns, whether Open
// succeeded or not.
func (s *FIDO2Strategy) openSlot(ctx context.Context, volume *luks.VolumeConfig, slot luks.KeySlot, authConfig *fido2.AuthenticationConfig) bool {
	// Authenticate with FIDO2 device
	key, err := s.platform.FIDO2.UnlockWithKey(authConfig)
	if err != nil {
		s.logger.Warnf("FIDO2 authentication failed for slot %d: %v", slot.Index, err)
		return false
	}
	defer clear(key)

	// Attempt LUKS unlock
	openOpts := &luks.OpenOptions{
		AllowDiscards: volume.AllowDiscards,
		Timeout:       volume.Timeout,
		KeySlot:       &slot.Index,
	}

	if err := s.platform.LUKS.Open(ctx, volume.DevicePath, volume.MappingName, key, openOpts); err != nil {
		s.logger.Warnf("LUKS open failed with slot %d: %v", slot.Index, err)
		return false
	}
	s.logger.Infof("Successfully unlocked %s with FIDO2 slot %d", volume.DevicePath, slot.Index)
	return true
}

// Install performs installation-time setup for FIDO2 strategy
func (s *FIDO2Strategy) Install(ctx context.Context, volume *luks.VolumeConfig, password []byte) error {
	s.logger.Infof("Installing FIDO2 strategy for %s", volume.DevicePath)

	// Check if FIDO2 handler is available
	if s.platform.FIDO2 == nil {
		return &MessageError{Msg: "FIDO2 handler not available"}
	}

	// Find the first available FIDO2 slot
	var targetSlot *luks.KeySlot
	for i := range volume.KeySlots {
		if volume.KeySlots[i].Type == luks.UnlockFIDO2 {
			targetSlot = &volume.KeySlots[i]
			break
		}
	}

	if targetSlot == nil {
		return &MessageError{Msg: "no FIDO2 key slot configured"}
	}

	// Boot can only rederive the key from the credential and salt kept in a
	// LUKS2 token, so a handler without a token area cannot hold this slot.
	tokens, ok := s.platform.LUKS.(luks.TokenHandler)
	if !ok {
		return &MessageError{Msg: "LUKS handler cannot store FIDO2 token metadata"}
	}

	// Create enrollment config
	enrollConfig := &fido2.EnrollmentConfig{
		RelyingParty: fido2.RelyingParty{
			ID:   fido2RelyingPartyID,
			Name: fmt.Sprintf("LUKS %s", volume.MappingName),
		},
		User: fido2.User{
			ID:          []byte(volume.MappingName),
			Name:        "root",
			DisplayName: "Root Volume",
		},
		Timeout: time.Duration(s.platform.Config.UnlockTimeout) * time.Second,
	}

	s.logger.Info("Please touch your security key to enroll...")

	// Enroll FIDO2 credential
	result, err := s.platform.FIDO2.EnrollKey(enrollConfig)
	if err != nil {
		return &WrappedError{Msg: "failed to enroll FIDO2 key", Err: err}
	}

	if len(result.CredentialID) == 0 {
		return &MessageError{Msg: "FIDO2 enrollment returned no credential ID"}
	}
	salt := result.Salt
	if len(salt) == 0 {
		salt = make([]byte, fido2SaltSize)
		if _, err := rand.Read(salt); err != nil {
			return &WrappedError{Msg: "failed to generate FIDO2 salt", Err: err}
		}
	}

	// The keyslot holds the hmac-secret the authenticator derives from the
	// credential and salt, the same derivation Unlock performs at boot. The
	// credential ID is public and is never key material.
	s.logger.Info("Please touch your security key again to derive the unlock key...")
	key, err := s.platform.FIDO2.UnlockWithKey(s.authConfig(fido2RelyingPartyID, result.CredentialID, salt))
	if err != nil {
		return &WrappedError{Msg: "failed to derive FIDO2 unlock key", Err: err}
	}

	// Add the key to the LUKS key slot
	// PBKDF2 when the keyslot policy is active (fips.KeyslotPolicyActive)
	addOpts := &luks.AddKeyOptions{
		KeySlot: &targetSlot.Index,
		KDFType: fips.GetKDF(),
		Hash:    fips.GetHash(),
	}

	s.logger.Info("Adding FIDO2 key to LUKS", "slot", targetSlot.Index, "fips", fips.KeyslotPolicyActive(), "kdf", addOpts.KDFType)
	err = s.platform.LUKS.AddKey(ctx, volume.DevicePath, password, key, addOpts)
	// The keyslot now holds the key; this copy is not needed on either path.
	clear(key)
	if err != nil {
		return &WrappedError{Msg: fmt.Sprintf("failed to add key to LUKS slot %d", targetSlot.Index), Err: err}
	}

	// Record credential, salt and relying party for boot
	if err := s.storeEnrollmentMetadata(ctx, tokens, volume.DevicePath, targetSlot, result.CredentialID, salt); err != nil {
		// Without its token the slot can never be unlocked; do not leave it behind.
		if killErr := s.platform.LUKS.KillSlot(ctx, volume.DevicePath, targetSlot.Index); killErr != nil {
			s.logger.Warnf("Failed to kill FIDO2 slot %d after token write failure: %v", targetSlot.Index, killErr)
		}
		return &WrappedError{Msg: fmt.Sprintf("failed to store FIDO2 token for LUKS slot %d", targetSlot.Index), Err: err}
	}

	s.logger.Infof("Successfully installed FIDO2 strategy in slot %d", targetSlot.Index)
	return nil
}

// loadAuthConfig builds the boot hmac-secret request from the fido2 LUKS2
// token Install wrote for the slot (#1365).
func (s *FIDO2Strategy) loadAuthConfig(ctx context.Context, devicePath string, slot luks.KeySlot) (*fido2.AuthenticationConfig, error) {
	token, _, err := s.findSlotToken(ctx, devicePath, slot.Index)
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, &MessageError{Msg: fmt.Sprintf("no FIDO2 token for LUKS slot %d", slot.Index)}
	}

	credentialID, err := decodeFIDO2Credential(token.FIDO2Credential)
	if err != nil || len(credentialID) == 0 {
		return nil, &MessageError{Msg: fmt.Sprintf("FIDO2 token for LUKS slot %d has no valid credential", slot.Index)}
	}
	salt, err := base64.StdEncoding.DecodeString(token.FIDO2Salt)
	if err != nil || len(salt) == 0 {
		return nil, &MessageError{Msg: fmt.Sprintf("FIDO2 token for LUKS slot %d has no valid salt", slot.Index)}
	}
	rp := token.FIDO2RP
	if rp == "" {
		rp = fido2RelyingPartyID
	}
	return s.authConfig(rp, credentialID, salt), nil
}

// slotMayNeedUV reports whether a slot's token sets fido2-up-required. The
// installer sets it for user presence and derives without user
// verification; platformd sets it when it derived with user verification.
// go-luks2's token has no fido2-uv-required field to tell them apart, and
// hmac-secret derives a different key with and without verification, so
// boot tries without first and asks for verification only when that fails.
func (s *FIDO2Strategy) slotMayNeedUV(ctx context.Context, devicePath string, slot luks.KeySlot) bool {
	token, _, err := s.findSlotToken(ctx, devicePath, slot.Index)
	return err == nil && token != nil && token.FIDO2UPRequired
}

// decodeFIDO2Credential decodes a token's credential ID: platformd records
// the ID as its caller gave it (hex or base64), the installer and the
// initrd record standard base64.
func decodeFIDO2Credential(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// authConfig is the hmac-secret request for one credential and salt, the same
// at enrolment and at boot so both derive the same key.
func (s *FIDO2Strategy) authConfig(rp string, credentialID, salt []byte) *fido2.AuthenticationConfig {
	timeout := fido2DefaultTimeout
	if s.platform.Config != nil && s.platform.Config.UnlockTimeout > 0 {
		timeout = time.Duration(s.platform.Config.UnlockTimeout) * time.Second
	}
	return &fido2.AuthenticationConfig{
		RelyingPartyID: rp,
		CredentialID:   credentialID,
		Salt:           salt,
		Timeout:        timeout,
	}
}

// findSlotToken returns the lowest-numbered fido2 token that names the slot,
// and its token ID, or nil when there is none.
func (s *FIDO2Strategy) findSlotToken(ctx context.Context, devicePath string, slotIndex int) (*luks.Token, int, error) {
	tokens, ok := s.platform.LUKS.(luks.TokenHandler)
	if !ok {
		return nil, -1, &MessageError{Msg: "LUKS handler cannot store FIDO2 token metadata"}
	}
	all, err := tokens.TokenList(ctx, devicePath)
	if err != nil {
		return nil, -1, &WrappedError{Msg: "failed to list LUKS2 tokens", Err: err}
	}
	ids := make([]int, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	want := strconv.Itoa(slotIndex)
	for _, id := range ids {
		token := all[id]
		if !isFIDO2Token(token) {
			continue
		}
		for _, ks := range token.Keyslots {
			if ks == want {
				return token, id, nil
			}
		}
	}
	return nil, -1, nil
}

// storeEnrollmentMetadata records the slot's credential, salt and relying
// party in a fido2 LUKS2 token (base64, the systemd-cryptenroll field layout).
func (s *FIDO2Strategy) storeEnrollmentMetadata(ctx context.Context, tokens luks.TokenHandler, devicePath string, slot *luks.KeySlot, credentialID, salt []byte) error {
	s.logger.Debugf("Storing FIDO2 enrollment token for slot %d", slot.Index)
	token := &luks.Token{
		Type:            luks.TokenTypeFIDO2,
		Keyslots:        []string{strconv.Itoa(slot.Index)},
		FIDO2Credential: base64.StdEncoding.EncodeToString(credentialID),
		FIDO2Salt:       base64.StdEncoding.EncodeToString(salt),
		FIDO2RP:         fido2RelyingPartyID,
		FIDO2UPRequired: true,
	}

	// A re-enrolment of the slot replaces its token, so boot reads only the
	// credential that matches the key now in the slot.
	existing, id, err := s.findSlotToken(ctx, devicePath, slot.Index)
	if err != nil {
		return err
	}
	if existing != nil {
		return tokens.TokenUpdate(ctx, devicePath, id, token)
	}
	_, err = tokens.TokenCreate(ctx, devicePath, token)
	return err
}
