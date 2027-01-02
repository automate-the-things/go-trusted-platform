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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/consolelogin"
)

const (
	challengeSize = 32

	// The authenticator data starts with the hash of the relying party, one
	// byte of flags and a counter of four bytes.
	relyingPartyHashSize = sha256.Size
	minAuthenticatorData = relyingPartyHashSize + 1 + 4

	flagUserPresent  = 1 << 0
	flagUserVerified = 1 << 2

	credentialType = "public-key"
	assertionType  = "webauthn.get"
)

// RefusedError is a login that was not allowed.
type RefusedError struct {
	Reason string
	Err    error
}

func (e *RefusedError) Error() string {
	if e.Err != nil {
		return e.Reason + ": " + e.Err.Error()
	}
	return e.Reason
}

func (e *RefusedError) Unwrap() error { return e.Err }

// login is one login at a terminal. Its functions are the terminal, the
// hardware key, the audit record and the session.
type login struct {
	out          io.Writer
	registration string

	// waitForEnter returns when the person at the terminal asks to log in.
	waitForEnter func() error

	// readPIN reads the PIN without echo.
	readPIN func() ([]byte, error)

	// assert has the hardware key answer the request options.
	assert func(ctx context.Context, relyingParty string, options, pin []byte) ([]byte, error)

	// record writes the audit record of the login.
	record func(auditRecord) error

	// startSession replaces the program by a session of the account.
	startSession func(account string) error
}

// run takes one login from the first key press to the session. It starts a
// session only after a verified answer of the registered key that is recorded.
func (l *login) run(ctx context.Context) error {
	l.say("\nPlug in your hardware key and press Enter to log in.\n")
	if err := l.waitForEnter(); err != nil {
		return err
	}

	registration, err := consolelogin.Read(l.registration)
	if err == nil {
		err = l.authenticate(ctx, registration)
	} else {
		registration = &consolelogin.Registration{}
		err = &RefusedError{Reason: "no usable registration", Err: err}
	}

	rec := auditRecord{
		Account:    registration.Account,
		Credential: registration.CredentialID,
		Outcome:    outcomeAccepted,
	}
	if err != nil {
		rec.Outcome = outcomeRefused
		rec.Reason = err.Error()
	}
	if recordErr := l.record(rec); recordErr != nil && err == nil {
		err = &RefusedError{Reason: "the login could not be recorded", Err: recordErr}
	}
	if err != nil {
		l.say("Login refused: " + err.Error() + "\n")
		return err
	}
	if err := l.startSession(registration.Account); err != nil {
		l.say("No session could be started: " + err.Error() + "\n")
		return err
	}
	return nil
}

// authenticate has the key answer a fresh challenge and verifies the answer.
func (l *login) authenticate(ctx context.Context, registration *consolelogin.Registration) error {
	key, err := registration.Key()
	if err != nil {
		return &RefusedError{Reason: "no usable registration", Err: err}
	}

	l.say("PIN of the hardware key: ")
	pin, err := l.readPIN()
	defer clear(pin)
	l.say("\n")
	if err != nil {
		return &RefusedError{Reason: "the PIN could not be read", Err: err}
	}
	if len(pin) == 0 {
		return &RefusedError{Reason: "no PIN was entered"}
	}

	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		return &RefusedError{Reason: "no challenge", Err: err}
	}
	options, err := json.Marshal(requestOptions{
		Challenge:        base64.RawURLEncoding.EncodeToString(challenge),
		RelyingParty:     registration.RelyingParty,
		AllowCredentials: []credentialDescriptor{{Type: credentialType, ID: registration.CredentialID}},
		UserVerification: "required",
	})
	if err != nil {
		return &RefusedError{Reason: "no request", Err: err}
	}

	l.say("Touch the hardware key when it blinks.\n")
	answer, err := l.assert(ctx, registration.RelyingParty, options, pin)
	if err != nil {
		return &RefusedError{Reason: "the hardware key did not answer for this node", Err: err}
	}
	return verifyAssertion(registration, key, challenge, answer)
}

// say writes to the terminal. A terminal that cannot be written to does not
// change the outcome of the login.
func (l *login) say(text string) {
	_, _ = fmt.Fprint(l.out, text)
}

// credentialDescriptor names a credential the key may answer with.
type credentialDescriptor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// requestOptions are WebAuthn's PublicKeyCredentialRequestOptions.
type requestOptions struct {
	Challenge        string                 `json:"challenge"`
	RelyingParty     string                 `json:"rpId"`
	AllowCredentials []credentialDescriptor `json:"allowCredentials"`
	UserVerification string                 `json:"userVerification"`
}

// assertion is the part of WebAuthn's PublicKeyCredential that a login reads.
type assertion struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Response struct {
		AuthenticatorData string `json:"authenticatorData"`
		ClientDataJSON    string `json:"clientDataJSON"`
		Signature         string `json:"signature"`
	} `json:"response"`
}

// verifyAssertion checks that answer is the registered credential's signature
// over challenge for the registered relying party, made with a touch and with
// the user verified.
func verifyAssertion(registration *consolelogin.Registration, key *ecdsa.PublicKey, challenge, answer []byte) error {
	var a assertion
	if err := json.Unmarshal(answer, &a); err != nil {
		return &RefusedError{Reason: "the answer cannot be read", Err: err}
	}
	if a.Type != credentialType || a.ID != registration.CredentialID {
		return &RefusedError{Reason: "the answer is of another credential"}
	}
	clientData, err := base64.RawURLEncoding.DecodeString(a.Response.ClientDataJSON)
	if err != nil {
		return &RefusedError{Reason: "the client data cannot be read", Err: err}
	}
	authData, err := base64.RawURLEncoding.DecodeString(a.Response.AuthenticatorData)
	if err != nil {
		return &RefusedError{Reason: "the authenticator data cannot be read", Err: err}
	}
	signature, err := base64.RawURLEncoding.DecodeString(a.Response.Signature)
	if err != nil {
		return &RefusedError{Reason: "the signature cannot be read", Err: err}
	}

	var signed struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(clientData, &signed); err != nil {
		return &RefusedError{Reason: "the client data cannot be read", Err: err}
	}
	if signed.Type != assertionType || signed.Challenge != base64.RawURLEncoding.EncodeToString(challenge) {
		return &RefusedError{Reason: "the answer is for another challenge"}
	}

	if len(authData) < minAuthenticatorData {
		return &RefusedError{Reason: "the authenticator data is too short"}
	}
	relyingParty := sha256.Sum256([]byte(registration.RelyingParty))
	if !bytes.Equal(authData[:relyingPartyHashSize], relyingParty[:]) {
		return &RefusedError{Reason: "the answer is for another relying party"}
	}
	flags := authData[relyingPartyHashSize]
	if flags&flagUserPresent == 0 {
		return &RefusedError{Reason: "the hardware key was not touched"}
	}
	if flags&flagUserVerified == 0 {
		return &RefusedError{Reason: "the hardware key did not verify its PIN"}
	}

	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientDataHash[:]...))
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return &RefusedError{Reason: "the signature is not of the registered key"}
	}
	return nil
}
