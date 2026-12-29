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

package bmc

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCertUser_BothModesRefused proves that every cert and user verb with a
// direct path refuses --bmc-host together with --profile-id before it opens a
// connection to the BMC.
func TestCertUser_BothModesRefused(t *testing.T) {
	certPath, keyPath := writeCertFiles(t)
	for _, args := range [][]string{
		{"cert", "get"},
		{"cert", "status"},
		{"cert", "replace", "--cert", certPath, "--key", keyPath},
		{"user", "list"},
		{"user", "create", "--username", "alice", "--role", "operator"},
		{"user", "delete", "--username", "ops"},
		{"user", "update-password", "--username", "ops"},
		{"user", "update-access", "--username", "ops", "--role", "operator"},
	} {
		t.Run(args[0]+" "+args[1], func(t *testing.T) {
			certCfg := withFakeCertManager(t, &fakeCertManager{cert: newTestCert(t)}, nil)
			userCfg := withFakeUserManager(t, &fakeUserManager{users: twoBMCUsers()}, nil)
			withPassword(t, "pw", nil)

			_, err := runBMC(t, tableGetFlags(), withArgs(withArgs(args, "--profile-id", "7"), standaloneIPMIArgs...)...)

			var conflict ErrBMCFlagConflict
			require.ErrorAs(t, err, &conflict)
			assert.Nil(t, *certCfg, "the certificate manager was opened")
			assert.Nil(t, *userCfg, "the user manager was opened")
		})
	}
}

// TestUser_SlotAndChannelRange proves that a slot or channel that does not fit
// the 8-bit IPMI field is refused, not cut to another slot or channel.
func TestUser_SlotAndChannelRange(t *testing.T) {
	create := []string{"user", "create", "--username", "alice", "--role", "operator"}
	access := []string{"user", "update-access", "--username", "ops", "--role", "operator"}
	for _, tt := range []struct {
		name string
		args []string
		flag string
	}{
		{"create slot", withArgs(create, "--slot", "261"), "--slot"},
		{"create channel", withArgs(create, "--channel", "257"), "--channel"},
		{"update-access channel", withArgs(access, "--channel", "257"), "--channel"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &fakeUserManager{users: twoBMCUsers()}
			opened := withFakeUserManager(t, mgr, nil)
			withPassword(t, "pw", nil)

			_, err := runBMC(t, tableGetFlags(), withArgs(tt.args, standaloneIPMIArgs...)...)

			var invalid *pflag.InvalidValueError
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, strings.TrimPrefix(tt.flag, "--"), invalid.GetFlag().Name)
			require.ErrorContains(t, err, tt.flag)
			assert.Nil(t, *opened, "the user manager was opened")
			assert.Nil(t, mgr.created)
			assert.Zero(t, mgr.privChannel)
		})
	}
}
