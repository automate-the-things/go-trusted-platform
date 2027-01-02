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
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/mock"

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

// TestFIDO2StrategyZeroisesDerivedKey checks that the hmac-secret key the
// authenticator derives is zeroised on every path through Unlock and Install
// once LUKS has used it.
func TestFIDO2StrategyZeroisesDerivedKey(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")
	credentialID := bytes.Repeat([]byte{0x11, 0x22}, 24)
	key := bytes.Repeat([]byte{0xa5}, 32)
	openErr := &cov964aError{op: "open"}
	addErr := &cov964aError{op: "add key"}
	secondSlot := luks.KeySlot{Index: 4, Type: luks.UnlockFIDO2}

	cases := []struct {
		name      string
		wantKeys  int
		wantError bool
		run       func(p *Platform, luksMock *MockLUKSHandler, s *FIDO2Strategy) error
	}{
		{
			name:     "Unlock open succeeds",
			wantKeys: 1,
			run: func(p *Platform, luksMock *MockLUKSHandler, s *FIDO2Strategy) error {
				cov964aFIDO2Tokens(p, luksMock, cov964aFIDO2Slot.Index)
				luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", key, mock.Anything).Return(nil)
				return s.Unlock(ctx, cov964aVolume(p, cov964aFIDO2Slot))
			},
		},
		{
			name:      "Unlock open fails on every slot",
			wantKeys:  2,
			wantError: true,
			run: func(p *Platform, luksMock *MockLUKSHandler, s *FIDO2Strategy) error {
				cov964aFIDO2Tokens(p, luksMock, cov964aFIDO2Slot.Index, secondSlot.Index)
				luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", key, mock.Anything).Return(openErr)
				return s.Unlock(ctx, cov964aVolume(p, cov964aFIDO2Slot, secondSlot))
			},
		},
		{
			name:     "Install AddKey succeeds",
			wantKeys: 1,
			run: func(p *Platform, luksMock *MockLUKSHandler, s *FIDO2Strategy) error {
				cov964aFIDO2Tokens(p, luksMock)
				luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, key, mock.Anything).Return(nil)
				return s.Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
			},
		},
		{
			name:      "Install AddKey fails",
			wantKeys:  1,
			wantError: true,
			run: func(p *Platform, luksMock *MockLUKSHandler, s *FIDO2Strategy) error {
				cov964aFIDO2Tokens(p, luksMock)
				luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, key, mock.Anything).Return(addErr)
				return s.Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fido := &cov964aFIDO2{credentialID: credentialID, key: key}
			p, luksMock := cov964aPlatform(t, nil, fido)
			err := tc.run(p, luksMock, NewFIDO2Strategy(p, logging.DefaultLogger()))
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, want error %v", err, tc.wantError)
			}
			luksMock.AssertExpectations(t)
			if len(fido.issued) != tc.wantKeys {
				t.Fatalf("keys derived = %d, want %d", len(fido.issued), tc.wantKeys)
			}
			for i, derived := range fido.issued {
				if !bytes.Equal(derived, make([]byte, len(key))) {
					t.Errorf("derived key %d not zeroised: %x", i, derived)
				}
			}
		})
	}
}

// cov964aFIDO2Tokens gives p a LUKS token area holding a fido2 token for each
// slot, as Install writes it, so Unlock reaches the authenticator.
func cov964aFIDO2Tokens(p *Platform, luksMock *MockLUKSHandler, slots ...int) {
	store := newFIDO2TokenLUKS(luksMock)
	for i, slot := range slots {
		store.tokens[i] = &luks.Token{
			Type:            luks.TokenTypeFIDO2,
			Keyslots:        []string{strconv.Itoa(slot)},
			FIDO2Credential: "Y3JlZA==",
			FIDO2Salt:       "c2FsdA==",
			FIDO2RP:         "luks-root",
		}
	}
	p.LUKS = store
}

var cov964aFIDO2Slot = luks.KeySlot{Index: 2, Type: luks.UnlockFIDO2}

func TestCov964aFIDO2CanUnlock(t *testing.T) {
	ctx := context.Background()

	t.Run("FIDO2 nil", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, nil)
		if NewFIDO2Strategy(p, logging.DefaultLogger()).CanUnlock(ctx, cov964aVolume(p, cov964aFIDO2Slot)) {
			t.Error("CanUnlock = true without a FIDO2 handler")
		}
	})

	t.Run("no FIDO2 slot", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, &cov964aFIDO2{})
		volume := cov964aVolume(p, luks.KeySlot{Index: 0, Type: luks.UnlockPassword})
		if NewFIDO2Strategy(p, logging.DefaultLogger()).CanUnlock(ctx, volume) {
			t.Error("CanUnlock = true without a FIDO2 slot")
		}
	})

	t.Run("FIDO2 slot", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, &cov964aFIDO2{})
		volume := cov964aVolume(p, luks.KeySlot{Index: 0, Type: luks.UnlockPassword}, cov964aFIDO2Slot)
		if !NewFIDO2Strategy(p, logging.DefaultLogger()).CanUnlock(ctx, volume) {
			t.Error("CanUnlock = false with a FIDO2 slot")
		}
	})
}

func TestCov964aFIDO2Unlock(t *testing.T) {
	key := bytes.Repeat([]byte{0xa5}, 32)

	t.Run("cancelled context", func(t *testing.T) {
		fido := &cov964aFIDO2{key: key}
		p, _ := cov964aPlatform(t, nil, fido)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p, cov964aFIDO2Slot))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Unlock = %v, want context.Canceled", err)
		}
		if len(fido.unlockConfigs) != 0 {
			t.Error("UnlockWithKey called after cancellation")
		}
	})

	t.Run("every slot fails authentication", func(t *testing.T) {
		fido := &cov964aFIDO2{unlockErr: &cov964aError{op: "assertion"}}
		p, luksMock := cov964aPlatform(t, nil, fido)
		cov964aFIDO2Tokens(p, luksMock, cov964aFIDO2Slot.Index, 4)
		volume := cov964aVolume(p, cov964aFIDO2Slot, luks.KeySlot{Index: 4, Type: luks.UnlockFIDO2})
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Unlock(context.Background(), volume)
		cov964aWantErr(t, err, "all FIDO2 slots failed", nil)
		if len(fido.unlockConfigs) != 2 {
			t.Errorf("UnlockWithKey calls = %d, want 2", len(fido.unlockConfigs))
		}
	})

	t.Run("Open fails", func(t *testing.T) {
		fido := &cov964aFIDO2{key: key}
		p, luksMock := cov964aPlatform(t, nil, fido)
		cov964aFIDO2Tokens(p, luksMock, cov964aFIDO2Slot.Index)
		luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", key, mock.Anything).
			Return(&cov964aError{op: "open"})
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Unlock(context.Background(), cov964aVolume(p, cov964aFIDO2Slot))
		cov964aWantErr(t, err, "all FIDO2 slots failed", nil)
		luksMock.AssertExpectations(t)
	})

	t.Run("success opens the FIDO2 slot", func(t *testing.T) {
		fido := &cov964aFIDO2{key: key}
		p, luksMock := cov964aPlatform(t, nil, fido)
		cov964aFIDO2Tokens(p, luksMock, cov964aFIDO2Slot.Index)
		var openOpts *luks.OpenOptions
		luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", key, mock.Anything).
			Run(func(args mock.Arguments) { openOpts = args.Get(4).(*luks.OpenOptions) }).Return(nil)
		volume := cov964aVolume(p, luks.KeySlot{Index: 0, Type: luks.UnlockPassword}, cov964aFIDO2Slot)

		if err := NewFIDO2Strategy(p, logging.DefaultLogger()).Unlock(context.Background(), volume); err != nil {
			t.Fatalf("Unlock: %v", err)
		}
		if openOpts.KeySlot == nil || *openOpts.KeySlot != cov964aFIDO2Slot.Index {
			t.Errorf("OpenOptions.KeySlot = %v, want %d", openOpts.KeySlot, cov964aFIDO2Slot.Index)
		}
		if !openOpts.AllowDiscards || openOpts.Timeout != 7 {
			t.Errorf("OpenOptions = %+v, want AllowDiscards and Timeout 7", openOpts)
		}
		if len(fido.unlockConfigs) != 1 || fido.unlockConfigs[0].RelyingPartyID != "luks-root" {
			t.Errorf("UnlockWithKey configs = %+v, want one for luks-root", fido.unlockConfigs)
		}
		luksMock.AssertExpectations(t)
	})
}

func TestCov964aFIDO2Install(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")
	credentialID := bytes.Repeat([]byte{0x11, 0x22}, 24) // 48 bytes

	t.Run("FIDO2 nil", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, nil)
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
		cov964aWantErr(t, err, "FIDO2 handler not available", nil)
	})

	t.Run("no FIDO2 slot", func(t *testing.T) {
		fido := &cov964aFIDO2{credentialID: credentialID}
		p, _ := cov964aPlatform(t, nil, fido)
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "no FIDO2 key slot configured", nil)
		if fido.enrollConfig != nil {
			t.Error("EnrollKey called without a FIDO2 slot")
		}
	})

	t.Run("EnrollKey error", func(t *testing.T) {
		enrollErr := &cov964aError{op: "enroll"}
		p, luksMock := cov964aPlatform(t, nil, &cov964aFIDO2{enrollErr: enrollErr})
		cov964aFIDO2Tokens(p, luksMock)
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
		cov964aWantErr(t, err, "failed to enroll FIDO2 key", enrollErr)
	})

	t.Run("AddKey error", func(t *testing.T) {
		addErr := &cov964aError{op: "add key"}
		p, luksMock := cov964aPlatform(t, nil, &cov964aFIDO2{credentialID: credentialID})
		cov964aFIDO2Tokens(p, luksMock)
		luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).Return(addErr)
		err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
		cov964aWantErr(t, err, "failed to add key to LUKS slot 2", addErr)
		luksMock.AssertExpectations(t)
	})
}
