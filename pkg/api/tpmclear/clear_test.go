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

package tpmclear

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassecret "github.com/jeremyhahn/go-quicbaas/sdk/go/secret"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// fakeTPM answers only Clear and Config. The embedded nil interface
// means any other call panics, so a change that starts calling
// something else is loud.
type fakeTPM struct {
	xkmssdk.TrustedPlatformModule

	cfg      *xkmssdk.TPMConfig
	clearErr error

	gotLockoutAuth []byte
	clearCalls     int
}

func (f *fakeTPM) Config() *xkmssdk.TPMConfig { return f.cfg }

func (f *fakeTPM) Clear(lockoutAuth []byte) error {
	f.clearCalls++
	f.gotLockoutAuth = lockoutAuth
	return f.clearErr
}

// soPIN seals the SO PIN as the hierarchy auth an owned TPM is configured with.
func soPIN(t *testing.T) *quicbaassecret.SecretValue {
	t.Helper()
	sv, err := quicbaassecret.NewSecretValue("", []byte("so-pin"), quicbaassecret.StrategyLiteral)
	require.NoError(t, err)
	return sv
}

// requireSOPIN fails unless sv still holds the SO PIN.
func requireSOPIN(t *testing.T, sv *quicbaassecret.SecretValue) {
	t.Helper()
	require.NotNil(t, sv)
	require.NoError(t, sv.WithBytes(func(auth []byte) error {
		assert.Equal(t, "so-pin", string(auth))
		return nil
	}))
}

func ownedConfig(t *testing.T) *xkmssdk.TPMConfig {
	t.Helper()
	return &xkmssdk.TPMConfig{
		SSRK:        &xkmssdk.SRKConfig{HierarchyAuth: soPIN(t)},
		EK:          &xkmssdk.EKConfig{HierarchyAuth: soPIN(t)},
		PlatformSRK: &xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000002, PlatformPolicy: true},
	}
}

func TestClear_SuccessEmptiesOwnerAndEndorsementAuth(t *testing.T) {
	tpm := &fakeTPM{cfg: ownedConfig(t)}

	require.NoError(t, Clear(tpm, []byte("lockout")))

	assert.Equal(t, 1, tpm.clearCalls)
	assert.Equal(t, []byte("lockout"), tpm.gotLockoutAuth)
	assert.Nil(t, tpm.cfg.SSRK.HierarchyAuth, "owner hierarchy auth must match the cleared TPM")
	assert.Nil(t, tpm.cfg.EK.HierarchyAuth, "endorsement hierarchy auth must match the cleared TPM")
	assert.Equal(t, &xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000002, PlatformPolicy: true}, tpm.cfg.PlatformSRK,
		"TPM2_Clear leaves the platform hierarchy alone")
}

func TestClear_RefusedClearKeepsAuth(t *testing.T) {
	refused := errors.New("TPM_RC_LOCKOUT")
	tpm := &fakeTPM{cfg: ownedConfig(t), clearErr: refused}

	err := Clear(tpm, []byte("wrong"))

	require.ErrorIs(t, err, refused)
	requireSOPIN(t, tpm.cfg.SSRK.HierarchyAuth)
	requireSOPIN(t, tpm.cfg.EK.HierarchyAuth)
}

func TestClear_NilTPM(t *testing.T) {
	err := Clear(nil, nil)

	require.ErrorAs(t, err, &ErrTPMUnavailable{})
	assert.Equal(t, "TPM service not available", err.Error())
}

func TestClear_ToleratesMissingConfigSections(t *testing.T) {
	cases := map[string]*xkmssdk.TPMConfig{
		"no config":  nil,
		"no ssrk":    {EK: &xkmssdk.EKConfig{HierarchyAuth: soPIN(t)}},
		"no ek":      {SSRK: &xkmssdk.SRKConfig{HierarchyAuth: soPIN(t)}},
		"no section": {},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			tpm := &fakeTPM{cfg: cfg}

			require.NoError(t, Clear(tpm, nil))

			assert.Equal(t, 1, tpm.clearCalls)
			if cfg != nil && cfg.SSRK != nil {
				assert.Nil(t, cfg.SSRK.HierarchyAuth)
			}
			if cfg != nil && cfg.EK != nil {
				assert.Nil(t, cfg.EK.HierarchyAuth)
			}
		})
	}
}
