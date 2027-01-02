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

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/consolelogin"
)

const testRelyingParty = "luks-alpine"

var (
	errNoCredential = errors.New("no credentials")
	errWrongPIN     = errors.New("invalid PIN")
)

// softKey is a hardware key in software. Its fields change what it signs.
type softKey struct {
	private      *ecdsa.PrivateKey
	credentialID string
	pin          string
	relyingParty string
	flags        byte

	// oldChallenge, when set, is signed in the place of the asked one.
	oldChallenge string
	// spoil changes the answer after the signature.
	spoil func(*assertion)

	challenges []string
	pinSeen    []byte
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &softKey{
		private:      private,
		credentialID: base64.RawURLEncoding.EncodeToString([]byte("credential-of-the-node")),
		pin:          strings.Repeat("4", 6),
		relyingParty: testRelyingParty,
		flags:        flagUserPresent | flagUserVerified,
	}
}

func (k *softKey) assert(_ context.Context, _ string, options, pin []byte) ([]byte, error) {
	k.pinSeen = pin
	var asked requestOptions
	if err := json.Unmarshal(options, &asked); err != nil {
		return nil, err
	}
	if len(asked.AllowCredentials) != 1 || asked.AllowCredentials[0].ID != k.credentialID {
		return nil, errNoCredential
	}
	if string(pin) != k.pin {
		return nil, errWrongPIN
	}
	k.challenges = append(k.challenges, asked.Challenge)
	challenge := asked.Challenge
	if k.oldChallenge != "" {
		challenge = k.oldChallenge
	}
	clientData, err := json.Marshal(map[string]string{
		"type": "webauthn.get", "challenge": challenge, "origin": "https://" + k.relyingParty,
	})
	if err != nil {
		return nil, err
	}
	rp := sha256.Sum256([]byte(k.relyingParty))
	authData := append(rp[:], k.flags, 0, 0, 0, 1)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, k.private, digest[:])
	if err != nil {
		return nil, err
	}
	a := assertion{ID: k.credentialID, Type: "public-key"}
	a.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(authData)
	a.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(clientData)
	a.Response.Signature = base64.RawURLEncoding.EncodeToString(signature)
	if k.spoil != nil {
		k.spoil(&a)
	}
	return json.Marshal(a)
}

// terminal is a login with a registered key, and what it did.
type terminal struct {
	*login
	key      *softKey
	auditLog string
	screen   bytes.Buffer
	sessions []string
}

func newTerminal(t *testing.T) *terminal {
	t.Helper()
	dir := t.TempDir()
	key := newSoftKey(t)
	public, err := x509.MarshalPKIXPublicKey(&key.private.PublicKey)
	require.NoError(t, err)
	term := &terminal{key: key, auditLog: filepath.Join(dir, "log", "audit.log")}
	registration := filepath.Join(dir, "registration.json")
	require.NoError(t, consolelogin.Write(registration, &consolelogin.Registration{
		CredentialID: key.credentialID,
		PublicKey:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})),
		RelyingParty: testRelyingParty,
		Account:      "root",
	}))
	trail := &auditTrail{path: term.auditLog, kernelLog: filepath.Join(dir, "no-kernel-log"), terminal: "/dev/tty1"}
	term.login = &login{
		out:          &term.screen,
		registration: registration,
		waitForEnter: func() error { return nil },
		readPIN:      func() ([]byte, error) { return []byte(key.pin), nil },
		assert:       key.assert,
		record:       trail.record,
		startSession: func(account string) error {
			term.sessions = append(term.sessions, account)
			return nil
		},
	}
	return term
}

// records returns the audit records and the text that holds them.
func (term *terminal) records(t *testing.T) ([]auditRecord, string) {
	t.Helper()
	data, err := os.ReadFile(term.auditLog)
	require.NoError(t, err)
	var records []auditRecord
	for line := range strings.Lines(string(data)) {
		var rec auditRecord
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		records = append(records, rec)
	}
	return records, string(data)
}

// requireRefused runs a login that is refused for reason and starts nothing.
func (term *terminal) requireRefused(t *testing.T, reason string) {
	t.Helper()
	err := term.run(t.Context())
	var refused *RefusedError
	require.ErrorAs(t, err, &refused)
	assert.Contains(t, err.Error(), reason)
	assert.Empty(t, term.sessions, "a refused login started a session")
	records, _ := term.records(t)
	require.Len(t, records, 1)
	assert.Equal(t, outcomeRefused, records[0].Outcome)
	assert.Contains(t, records[0].Reason, reason)
}

func TestLogin_RegisteredKeyStartsTheSession(t *testing.T) {
	t.Parallel()
	term := newTerminal(t)
	require.NoError(t, term.run(t.Context()))
	require.NoError(t, term.run(t.Context()))
	assert.Equal(t, []string{"root", "root"}, term.sessions)

	require.Len(t, term.key.challenges, 2)
	assert.NotEqual(t, term.key.challenges[0], term.key.challenges[1], "two logins had one challenge")
	assert.Equal(t, make([]byte, len(term.key.pin)), term.key.pinSeen, "the PIN is still in memory")
	assert.NotContains(t, term.screen.String(), term.key.pin)
}

func TestLogin_UnknownKeyRefused(t *testing.T) {
	t.Parallel()
	t.Run("the key does not hold the credential", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		other := newSoftKey(t)
		other.credentialID = base64.RawURLEncoding.EncodeToString([]byte("credential-of-another-node"))
		term.assert = other.assert
		term.requireRefused(t, errNoCredential.Error())
	})
	t.Run("the key claims the credential and signs with its own key", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		term.assert = newSoftKey(t).assert
		term.requireRefused(t, "signature")
	})
	t.Run("the key answers with its own credential", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		term.key.spoil = func(a *assertion) { a.ID = base64.RawURLEncoding.EncodeToString([]byte("another")) }
		term.requireRefused(t, "another credential")
	})
	t.Run("no key is plugged in", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		term.assert = assertWithKey(noKeys{})
		term.requireRefused(t, "did not answer")
	})
}

func TestLogin_AnswerRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*softKey)
		reason string
	}{
		"no touch":              {func(k *softKey) { k.flags = flagUserVerified }, "not touched"},
		"user not verified":     {func(k *softKey) { k.flags = flagUserPresent }, "did not verify"},
		"another relying party": {func(k *softKey) { k.relyingParty = "elsewhere" }, "relying party"},
		"an old challenge": {func(k *softKey) {
			k.oldChallenge = base64.RawURLEncoding.EncodeToString([]byte("an earlier login"))
		}, "another challenge"},
		"a wrong signature": {func(k *softKey) {
			k.spoil = func(a *assertion) { a.Response.Signature = base64.RawURLEncoding.EncodeToString([]byte("none")) }
		}, "signature"},
		"short authenticator data": {func(k *softKey) {
			k.spoil = func(a *assertion) { a.Response.AuthenticatorData = "" }
		}, "too short"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			term := newTerminal(t)
			tc.change(term.key)
			term.requireRefused(t, tc.reason)
		})
	}
}

func TestLogin_PINRefused(t *testing.T) {
	t.Parallel()
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		term.readPIN = func() ([]byte, error) { return nil, nil }
		term.requireRefused(t, "no PIN")
		assert.Empty(t, term.key.challenges, "the key was asked without a PIN")
	})
	t.Run("wrong", func(t *testing.T) {
		t.Parallel()
		term := newTerminal(t)
		typed := []byte(strings.Repeat("5", 6))
		term.readPIN = func() ([]byte, error) { return typed, nil }
		term.requireRefused(t, errWrongPIN.Error())
		assert.Equal(t, make([]byte, 6), typed, "the PIN is still in memory")
	})
}

func TestLogin_UnusableRegistrationRefused(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, path string){
		"absent":  func(t *testing.T, path string) { require.NoError(t, os.Remove(path)) },
		"empty":   func(t *testing.T, path string) { require.NoError(t, os.WriteFile(path, nil, 0o600)) },
		"no key":  func(t *testing.T, path string) { require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600)) },
		"garbage": func(t *testing.T, path string) { require.NoError(t, os.WriteFile(path, []byte("{"), 0o600)) },
		"writable by others": func(t *testing.T, path string) {
			require.NoError(t, os.Chmod(path, 0o666))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			term := newTerminal(t)
			change(t, term.registration)
			term.requireRefused(t, "no usable registration")
			assert.Empty(t, term.key.challenges)
		})
	}
}

func TestLogin_EachLoginIsAudited(t *testing.T) {
	t.Parallel()
	term := newTerminal(t)
	require.NoError(t, term.run(t.Context()))
	term.key.flags = 0
	require.Error(t, term.run(t.Context()))

	records, text := term.records(t)
	require.Len(t, records, 2)
	for i, outcome := range []string{outcomeAccepted, outcomeRefused} {
		assert.Equal(t, outcome, records[i].Outcome)
		assert.Equal(t, auditEvent, records[i].Event)
		assert.Equal(t, "root", records[i].Account)
		assert.Equal(t, term.key.credentialID, records[i].Credential)
		assert.Equal(t, "/dev/tty1", records[i].Terminal)
		assert.False(t, records[i].Time.IsZero())
	}
	assert.NotContains(t, text, term.key.pin, "the audit log holds the PIN")
}

func TestLogin_UnrecordedLoginStartsNoSession(t *testing.T) {
	t.Parallel()
	term := newTerminal(t)
	// A file in the place of the directory: the audit log cannot be made.
	require.NoError(t, os.WriteFile(filepath.Dir(term.auditLog), nil, 0o600))
	err := term.run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not be recorded")
	assert.Empty(t, term.sessions)
}

func TestAuditTrail_KernelLogTakesTheRecord(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blocked := filepath.Join(dir, "log")
	kernelLog := filepath.Join(dir, "kmsg")
	require.NoError(t, os.WriteFile(blocked, nil, 0o600))
	require.NoError(t, os.WriteFile(kernelLog, nil, 0o600))
	trail := &auditTrail{path: filepath.Join(blocked, "audit.log"), kernelLog: kernelLog}
	require.NoError(t, trail.record(auditRecord{Outcome: outcomeAccepted, Account: "root"}))
	data, err := os.ReadFile(kernelLog)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"outcome":"accepted"`)
}

func TestReadLine(t *testing.T) {
	t.Parallel()
	r := strings.NewReader("typed\nPIN")
	require.NoError(t, readLine(r))
	assert.Equal(t, 3, r.Len(), "bytes after the line were read")
	require.NoError(t, readLine(strings.NewReader("\r")))
	require.Error(t, readLine(strings.NewReader("no end")))
}

// noKeys is a machine with no hardware key.
type noKeys struct{}

func (noKeys) Enumerate(uint16, uint16) ([]fido2.HIDDevice, error) { return nil, nil }

func (noKeys) Open(string) (fido2.HIDDevice, error) { return nil, errNoCredential }
