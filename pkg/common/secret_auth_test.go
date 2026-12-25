// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0

package common

import (
	"testing"

	"github.com/stretchr/testify/require"

	quicbaassecret "github.com/jeremyhahn/go-quicbaas/sdk/go/secret"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

func TestPasswordFromSecret(t *testing.T) {
	password, err := PasswordFromSecret(nil)
	require.NoError(t, err)
	require.Nil(t, password)

	password, err = PasswordFromSecret(&quicbaassecret.SecretValue{})
	require.NoError(t, err)
	require.Nil(t, password)

	sealed, err := quicbaassecret.NewSecretValue("", []byte("owner-pin"), quicbaassecret.StrategyLiteral)
	require.NoError(t, err)
	password, err = PasswordFromSecret(sealed)
	require.NoError(t, err)
	require.Equal(t, []byte("owner-pin"), password.Bytes())

	_, err = PasswordFromSecret(&quicbaassecret.SecretValue{Raw: "kms://unresolved"})
	require.Error(t, err, "an unresolved secret is never read as no auth")
}

func TestTPMPolicyName(t *testing.T) {
	require.Equal(t, xkmssdk.TPMPolicyPlatform, TPMPolicyName(true))
	require.Empty(t, TPMPolicyName(false))
}
