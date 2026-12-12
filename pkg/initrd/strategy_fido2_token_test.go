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
	"testing"

	"github.com/stretchr/testify/mock"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// fido2TokenLUKS is a LUKS handler with an in-memory LUKS2 token area, the
// way the production CryptsetupHandler carries one.
type fido2TokenLUKS struct {
	*MockLUKSHandler
	tokens    map[int]*luks.Token
	createErr error
}

var _ luks.HandlerWithTokens = (*fido2TokenLUKS)(nil)

func newFIDO2TokenLUKS(m *MockLUKSHandler) *fido2TokenLUKS {
	return &fido2TokenLUKS{MockLUKSHandler: m, tokens: map[int]*luks.Token{}}
}

func (l *fido2TokenLUKS) TokenCreate(_ context.Context, _ string, token *luks.Token) (int, error) {
	if l.createErr != nil {
		return -1, l.createErr
	}
	for id := 0; id < luks.MaxTokenSlots; id++ {
		if _, ok := l.tokens[id]; !ok {
			l.tokens[id] = token
			return id, nil
		}
	}
	return -1, luks.ErrTokenNoFreeSlot
}

func (l *fido2TokenLUKS) TokenCreateAt(_ context.Context, _ string, id int, token *luks.Token) error {
	if _, ok := l.tokens[id]; ok {
		return &luks.TokenSlotOccupiedError{ID: id}
	}
	l.tokens[id] = token
	return nil
}

func (l *fido2TokenLUKS) TokenRead(_ context.Context, _ string, id int) (*luks.Token, error) {
	t, ok := l.tokens[id]
	if !ok {
		return nil, &luks.TokenNotFoundError{ID: id}
	}
	return t, nil
}

func (l *fido2TokenLUKS) TokenDelete(_ context.Context, _ string, id int) error {
	delete(l.tokens, id)
	return nil
}

func (l *fido2TokenLUKS) TokenUpdate(_ context.Context, _ string, id int, token *luks.Token) error {
	if _, ok := l.tokens[id]; !ok {
		return &luks.TokenNotFoundError{ID: id}
	}
	l.tokens[id] = token
	return nil
}

func (l *fido2TokenLUKS) TokenList(_ context.Context, _ string) (map[int]*luks.Token, error) {
	out := make(map[int]*luks.Token, len(l.tokens))
	for id, t := range l.tokens {
		out[id] = t
	}
	return out, nil
}

func (l *fido2TokenLUKS) TokenExists(_ context.Context, _ string, id int) (bool, error) {
	_, ok := l.tokens[id]
	return ok, nil
}

func (l *fido2TokenLUKS) TokenCount(_ context.Context, _ string) (int, error) {
	return len(l.tokens), nil
}

// TestFIDO2StrategyInstallPersistsTokenForBoot is #1365: the slot an
// enrolment fills must be unlockable at boot, so Install enrolls the key the
// authenticator derives (not the public credential ID), records credential,
// salt and relying party in a LUKS2 fido2 token for the slot, and Unlock reads
// that token back and derives the same key.
func TestFIDO2StrategyInstallPersistsTokenForBoot(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")
	credentialID := bytes.Repeat([]byte{0x11, 0x22}, 24)
	derived := bytes.Repeat([]byte{0x5a}, 32)

	fido := &cov964aFIDO2{credentialID: credentialID, key: derived}
	p, luksMock := cov964aPlatform(t, nil, fido)
	store := newFIDO2TokenLUKS(luksMock)
	p.LUKS = store
	luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, derived, mock.Anything).Return(nil)

	strategy := NewFIDO2Strategy(p, logging.DefaultLogger())
	if err := strategy.Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password); err != nil {
		t.Fatalf("Install: %v", err)
	}
	// A second enrolment of the slot replaces its token rather than adding one.
	if err := strategy.Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password); err != nil {
		t.Fatalf("second Install: %v", err)
	}
	luksMock.AssertExpectations(t)

	if len(store.tokens) != 1 {
		t.Fatalf("tokens = %d, want 1", len(store.tokens))
	}
	var token *luks.Token
	for _, tok := range store.tokens {
		token = tok
	}
	if token.Type != luks.TokenTypeFIDO2 || len(token.Keyslots) != 1 || token.Keyslots[0] != "2" {
		t.Fatalf("token = %+v, want a fido2 token for keyslot 2", token)
	}
	if token.FIDO2RP != "luks-root" || !token.FIDO2UPRequired {
		t.Errorf("token RP/UP = %q/%v, want luks-root/true", token.FIDO2RP, token.FIDO2UPRequired)
	}
	cred, err := base64.StdEncoding.DecodeString(token.FIDO2Credential)
	if err != nil || !bytes.Equal(cred, credentialID) {
		t.Errorf("token credential = %q (%v), want the enrolled credential", token.FIDO2Credential, err)
	}
	salt, err := base64.StdEncoding.DecodeString(token.FIDO2Salt)
	if err != nil || len(salt) != 32 {
		t.Fatalf("token salt = %q (%v), want 32 bytes", token.FIDO2Salt, err)
	}
	enrolCfg := fido.unlockConfigs[len(fido.unlockConfigs)-1]
	if !bytes.Equal(enrolCfg.CredentialID, credentialID) || !bytes.Equal(enrolCfg.Salt, salt) {
		t.Errorf("enrolment derived with %+v, want the stored credential and salt", enrolCfg)
	}

	luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", derived, mock.Anything).Return(nil)
	fido.unlockConfigs = nil
	if err := strategy.Unlock(ctx, cov964aVolume(p, cov964aFIDO2Slot)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if len(fido.unlockConfigs) != 1 {
		t.Fatalf("UnlockWithKey calls = %d, want 1", len(fido.unlockConfigs))
	}
	bootCfg := fido.unlockConfigs[0]
	if !bytes.Equal(bootCfg.CredentialID, credentialID) || !bytes.Equal(bootCfg.Salt, salt) || bootCfg.RelyingPartyID != "luks-root" {
		t.Errorf("boot auth config = %+v, want the stored credential, salt and luks-root", bootCfg)
	}
}

// TestFIDO2StrategyUnlockSkipsSlotWithoutToken: a FIDO2 slot with no token
// cannot be derived, so no touch is asked for.
func TestFIDO2StrategyUnlockSkipsSlotWithoutToken(t *testing.T) {
	fido := &cov964aFIDO2{key: bytes.Repeat([]byte{0x5a}, 32)}
	p, luksMock := cov964aPlatform(t, nil, fido)
	p.LUKS = newFIDO2TokenLUKS(luksMock)

	err := NewFIDO2Strategy(p, logging.DefaultLogger()).Unlock(context.Background(), cov964aVolume(p, cov964aFIDO2Slot))
	cov964aWantErr(t, err, "all FIDO2 slots failed", nil)
	if len(fido.unlockConfigs) != 0 {
		t.Errorf("UnlockWithKey called %d times for a slot with no token", len(fido.unlockConfigs))
	}
}

// TestFIDO2StrategyInstallTokenWriteFails: a keyslot whose token cannot be
// written is unreachable at boot, so Install kills it and reports the error.
func TestFIDO2StrategyInstallTokenWriteFails(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")
	derived := bytes.Repeat([]byte{0x5a}, 32)
	fido := &cov964aFIDO2{credentialID: bytes.Repeat([]byte{0x33}, 48), key: derived}
	p, luksMock := cov964aPlatform(t, nil, fido)
	store := newFIDO2TokenLUKS(luksMock)
	writeErr := &cov964aError{op: "token create"}
	store.createErr = writeErr
	p.LUKS = store
	luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, derived, mock.Anything).Return(nil)
	luksMock.On("KillSlot", mock.Anything, p.Config.RootDevice, cov964aFIDO2Slot.Index).Return(nil)

	err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p, cov964aFIDO2Slot), password)
	cov964aWantErr(t, err, "failed to store FIDO2 token for LUKS slot 2", writeErr)
	luksMock.AssertExpectations(t)
}

// TestFIDO2StrategyInstallNeedsTokenSupport: a LUKS handler with no token
// area cannot persist the enrolment, so Install refuses before any touch.
func TestFIDO2StrategyInstallNeedsTokenSupport(t *testing.T) {
	fido := &cov964aFIDO2{credentialID: bytes.Repeat([]byte{0x33}, 48)}
	p, _ := cov964aPlatform(t, nil, fido)

	err := NewFIDO2Strategy(p, logging.DefaultLogger()).Install(context.Background(), cov964aVolume(p, cov964aFIDO2Slot), []byte("pw"))
	cov964aWantErr(t, err, "LUKS handler cannot store FIDO2 token metadata", nil)
	if fido.enrollConfig != nil {
		t.Error("EnrollKey called without token support")
	}
}
