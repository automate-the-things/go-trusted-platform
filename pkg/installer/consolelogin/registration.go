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

// Package consolelogin is the registration of the hardware key that logs in
// at a node's screen: the installer writes it and platform-login reads it. It
// holds public values only.
package consolelogin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

const (
	// RegistrationPath is the registration on the installed system.
	RegistrationPath = "/etc/platform-login.json"

	// ProgramPath is the login program on the installed system.
	ProgramPath = "/usr/bin/platform-login"
)

// accountName is a login name that cannot be read as an option of login(1).
var accountName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Registration names a hardware key and the account it logs in to.
type Registration struct {
	// CredentialID is the credential on the key, base64url without padding.
	CredentialID string `json:"credential_id"`

	// PublicKey is the credential's ES256 public key in PEM.
	PublicKey string `json:"public_key"`

	// RelyingParty is the relying party the credential was made for.
	RelyingParty string `json:"relying_party"`

	// Account is the account a login starts a session of.
	Account string `json:"account"`
}

// RegistrationError reports a registration that cannot be used.
type RegistrationError struct {
	Reason string
	Err    error
}

func (e *RegistrationError) Error() string {
	if e.Err != nil {
		return "hardware key registration: " + e.Reason + ": " + e.Err.Error()
	}
	return "hardware key registration: " + e.Reason
}

func (e *RegistrationError) Unwrap() error { return e.Err }

// Key checks every field and returns the public key.
func (r *Registration) Key() (*ecdsa.PublicKey, error) {
	if id, err := base64.RawURLEncoding.DecodeString(r.CredentialID); err != nil || len(id) == 0 {
		return nil, &RegistrationError{Reason: "no valid credential ID", Err: err}
	}
	if r.RelyingParty == "" {
		return nil, &RegistrationError{Reason: "no relying party"}
	}
	if !accountName.MatchString(r.Account) {
		return nil, &RegistrationError{Reason: "no valid account"}
	}
	block, _ := pem.Decode([]byte(r.PublicKey))
	if block == nil {
		return nil, &RegistrationError{Reason: "no public key"}
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, &RegistrationError{Reason: "public key", Err: err}
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, &RegistrationError{Reason: "the public key is not an ES256 key"}
	}
	return key, nil
}

// Write checks r and writes it to path, writable by its owner alone.
func Write(path string, r *Registration) error {
	if _, err := r.Key(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return &RegistrationError{Reason: "encode", Err: err}
	}
	return ReplaceFile(path, append(data, '\n'), 0o600)
}

// ReplaceFile puts data at path in one step, so that a reader sees the old
// content or the new one.
func ReplaceFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return &RegistrationError{Reason: "write " + path, Err: err}
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return &RegistrationError{Reason: "write " + path, Err: err}
	}
	return nil
}

// Read returns the registration at path. The file must belong to the user the
// program runs as, root on a node, and nobody else may be able to write it.
func Read(path string) (*Registration, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &RegistrationError{Reason: "read", Err: err}
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int(owner.Uid) != os.Geteuid() || info.Mode().Perm()&0o022 != 0 {
		return nil, &RegistrationError{Reason: path + " can be written by another user"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &RegistrationError{Reason: "read", Err: err}
	}
	r := &Registration{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, &RegistrationError{Reason: "decode", Err: err}
	}
	if _, err := r.Key(); err != nil {
		return nil, err
	}
	return r, nil
}
