// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0

package common

import (
	"bytes"

	quicbaassecret "github.com/jeremyhahn/go-quicbaas/sdk/go/secret"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// PasswordFromSecret returns the auth value sv holds as an SDK password. A
// nil or unconfigured secret is no auth and returns nil. A configured secret
// that was never resolved, or that cannot be read, is an error: reading it as
// "no auth" would create or open a TPM object under the empty auth.
func PasswordFromSecret(sv *quicbaassecret.SecretValue) (xkmssdk.Password, error) {
	if sv == nil {
		return nil, nil
	}
	var password xkmssdk.Password
	err := sv.WithBytes(func(value []byte) error {
		if len(value) == 0 {
			if sv.Raw != "" {
				return &MessageError{Msg: "the configured auth secret is not resolved"}
			}
			return nil
		}
		held, err := xkmssdk.NewPassword(bytes.Clone(value))
		if err != nil {
			return err
		}
		password = held
		return nil
	})
	if err != nil {
		return nil, &WrappedError{Msg: "failed to read the auth secret", Err: err}
	}
	return password, nil
}

// TPMPolicyName returns the TPM policy a platform-policy setting names: the
// SDK's built-in platform policy when it is on, no policy when it is off.
func TPMPolicyName(platformPolicy bool) string {
	if platformPolicy {
		return xkmssdk.TPMPolicyPlatform
	}
	return ""
}
