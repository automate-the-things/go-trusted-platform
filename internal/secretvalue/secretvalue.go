// Package secretvalue is the platform's seam for the sealed SecretValue that
// secret-bearing TPM config fields carry (TPMConfig hierarchy auth, key
// passwords). It reaches the type and its constructor through the
// go-quicbaas SDK re-exports, so platform code never imports go-xkms or
// go-qrdb directly (Layer-5 boundary, pkg/arch layer guard).
package secretvalue

import (
	"crypto/subtle"

	sdksecret "github.com/jeremyhahn/go-quicbaas/sdk/go/secret"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// SecretValue is a resolved secret sealed in its own enclave.
type SecretValue = sdksecret.SecretValue

// NewLiteral seals value into a fresh SecretValue with no reference string,
// for a runtime value the caller already holds (a CLI flag, an SO PIN). Every
// call seals a new enclave: a SecretValue has one owner, so each config field
// must get its own.
func NewLiteral(value []byte) (*SecretValue, error) {
	return sdksecret.NewSecretValue("", value, sdksecret.StrategyLiteral)
}

// Password converts sv into a Password, returning (nil, nil) when sv carries
// no password material.
//
// The enclave is read first: a SecretValue resolved through a registry holds
// its plaintext only there. A resolved value always carries a Strategy, so an
// empty enclave with a Strategy set is a genuine empty password and Raw (the
// reference it was resolved from) is not used. Only a never-resolved value
// (no Strategy, straight off a config decode) treats Raw as the plaintext.
func Password(sv *SecretValue) (xkmssdk.Password, error) {
	if sv == nil {
		return nil, nil
	}
	var pw xkmssdk.Password
	if err := sv.WithBytes(func(b []byte) error {
		if len(b) == 0 {
			return nil
		}
		p, err := xkmssdk.NewPassword(b)
		if err != nil {
			return err
		}
		pw = p
		return nil
	}); err != nil {
		return nil, err
	}
	if pw != nil {
		return pw, nil
	}
	if sv.Strategy != "" || sv.Raw == "" {
		return nil, nil
	}
	return xkmssdk.NewPasswordFromString(sv.Raw)
}

// Empty reports whether sv carries no secret, by the rule of Password: a
// never-resolved value (no Strategy) that holds only Raw is not empty. A value
// that cannot be read is an error, never an empty value.
func Empty(sv *SecretValue) (bool, error) {
	if sv == nil {
		return true, nil
	}
	empty := true
	if err := sv.WithBytes(func(b []byte) error {
		empty = len(b) == 0
		return nil
	}); err != nil {
		return false, err
	}
	return empty && (sv.Strategy != "" || sv.Raw == ""), nil
}

// Equal reports whether sv's plaintext is exactly want, comparing in
// constant time inside the enclave borrow so the plaintext never reaches
// the Go heap. A nil sv equals only an empty want.
func Equal(sv *SecretValue, want []byte) bool {
	if sv == nil {
		return len(want) == 0
	}
	equal := false
	if err := sv.WithBytes(func(b []byte) error {
		equal = len(b) == len(want) && subtle.ConstantTimeCompare(b, want) == 1
		return nil
	}); err != nil {
		return false
	}
	return equal
}
