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
	"encoding/base64"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

func TestNewFIDO2Strategy(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewFIDO2Strategy(platform, logger)

	if strategy == nil {
		t.Fatal("NewFIDO2Strategy returned nil")
	}

	if strategy.Name() != "FIDO2" {
		t.Errorf("expected name FIDO2, got %s", strategy.Name())
	}

	if strategy.Priority() != 3 {
		t.Errorf("expected priority 3, got %d", strategy.Priority())
	}
}

func TestFIDO2StrategyUnlockNoFIDO2Slots(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewFIDO2Strategy(platform, logger)

	ctx := context.Background()
	volume := &luks.VolumeConfig{
		DevicePath:  "/dev/sda2",
		MappingName: "cryptroot",
		KeySlots: []luks.KeySlot{
			{Index: 0, Type: luks.UnlockPassword},
		},
	}

	err := strategy.Unlock(ctx, volume)
	if err == nil {
		t.Error("expected error when no FIDO2 slots")
	}
}

func TestFIDO2StrategyUnlockContextCanceled(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewFIDO2Strategy(platform, logger)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	volume := &luks.VolumeConfig{
		DevicePath:  "/dev/sda2",
		MappingName: "cryptroot",
		KeySlots: []luks.KeySlot{
			{Index: 0, Type: luks.UnlockFIDO2},
		},
	}

	err := strategy.Unlock(ctx, volume)
	if err == nil {
		t.Error("expected error for canceled context")
	}
}

func TestFIDO2StrategyInstallNoHandler(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.FIDO2 = nil

	strategy := NewFIDO2Strategy(platform, logger)

	ctx := context.Background()
	volume := &luks.VolumeConfig{
		DevicePath:  "/dev/sda2",
		MappingName: "cryptroot",
		KeySlots: []luks.KeySlot{
			{Index: 0, Type: luks.UnlockFIDO2},
		},
	}

	err := strategy.Install(ctx, volume, []byte("password"))
	if err == nil {
		t.Error("expected error when FIDO2 handler is nil")
	}
}

func TestFIDO2StrategyInstallNoFIDO2Slot(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewFIDO2Strategy(platform, logger)

	ctx := context.Background()
	volume := &luks.VolumeConfig{
		DevicePath:  "/dev/sda2",
		MappingName: "cryptroot",
		KeySlots: []luks.KeySlot{
			{Index: 0, Type: luks.UnlockPassword},
		},
	}

	err := strategy.Install(ctx, volume, []byte("password"))
	if err == nil {
		t.Error("expected error when no FIDO2 key slot configured")
	}
}

func TestFIDO2StrategyLoadAuthConfig(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	store := newFIDO2TokenLUKS(platform.LUKS.(*MockLUKSHandler))
	platform.LUKS = store
	store.tokens[0] = &luks.Token{
		Type:            luks.TokenTypeFIDO2,
		Keyslots:        []string{"0"},
		FIDO2Credential: "Y3JlZA==",
		FIDO2Salt:       "c2FsdA==",
		FIDO2RP:         "luks-root",
	}

	strategy := NewFIDO2Strategy(platform, logger)

	slot := luks.KeySlot{
		Index: 0,
		Type:  luks.UnlockFIDO2,
	}

	config, err := strategy.loadAuthConfig(context.Background(), "/dev/sda2", slot)
	if err != nil {
		t.Fatalf("loadAuthConfig failed: %v", err)
	}

	if config.RelyingPartyID != "luks-root" {
		t.Errorf("expected relying party ID luks-root, got %s", config.RelyingPartyID)
	}
	if string(config.CredentialID) != "cred" || string(config.Salt) != "salt" {
		t.Errorf("credential/salt = %q/%q, want cred/salt", config.CredentialID, config.Salt)
	}
	if config.Timeout == 0 {
		t.Error("expected non-zero timeout")
	}
}

func TestFIDO2StrategyLoadAuthConfigDifferentSlots(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	store := newFIDO2TokenLUKS(platform.LUKS.(*MockLUKSHandler))
	platform.LUKS = store
	// One token per slot, plus a non-FIDO2 token naming slot 1 that must be ignored.
	store.tokens[0] = &luks.Token{Type: luks.TokenTypeTPM2, Keyslots: []string{"1"}}
	for i, idx := range []int{1, 5} {
		store.tokens[i+1] = &luks.Token{
			Type:            luks.TokenTypeFIDO2,
			Keyslots:        []string{strconv.Itoa(idx)},
			FIDO2Credential: base64.StdEncoding.EncodeToString([]byte{byte(idx)}),
			FIDO2Salt:       "c2FsdA==",
		}
	}

	strategy := NewFIDO2Strategy(platform, logger)

	for _, idx := range []int{1, 5} {
		config, err := strategy.loadAuthConfig(context.Background(), "/dev/sda2", luks.KeySlot{Index: idx, Type: luks.UnlockFIDO2})
		if err != nil {
			t.Errorf("loadAuthConfig failed for slot %d: %v", idx, err)
			continue
		}
		if len(config.CredentialID) != 1 || int(config.CredentialID[0]) != idx {
			t.Errorf("slot %d credential = %v, want its own token", idx, config.CredentialID)
		}
		if config.RelyingPartyID != "luks-root" {
			t.Errorf("slot %d relying party = %q, want the luks-root default", idx, config.RelyingPartyID)
		}
	}

	for _, idx := range []int{0, 10} {
		if _, err := strategy.loadAuthConfig(context.Background(), "/dev/sda2", luks.KeySlot{Index: idx, Type: luks.UnlockFIDO2}); err == nil {
			t.Errorf("loadAuthConfig for slot %d with no token: want error", idx)
		}
	}
}

func TestFIDO2StrategyStoreEnrollmentMetadata(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	store := newFIDO2TokenLUKS(platform.LUKS.(*MockLUKSHandler))
	platform.LUKS = store

	strategy := NewFIDO2Strategy(platform, logger)

	slot := &luks.KeySlot{
		Index: 3,
		Type:  luks.UnlockFIDO2,
	}

	if err := strategy.storeEnrollmentMetadata(context.Background(), store, "/dev/sda2", slot, []byte("cred"), []byte("salt")); err != nil {
		t.Fatalf("storeEnrollmentMetadata: %v", err)
	}
	tok := store.tokens[0]
	if tok == nil || tok.Type != luks.TokenTypeFIDO2 || tok.Keyslots[0] != "3" ||
		tok.FIDO2Credential != "Y3JlZA==" || tok.FIDO2Salt != "c2FsdA==" {
		t.Errorf("token = %+v, want a fido2 token for slot 3 with base64 credential and salt", tok)
	}
}
