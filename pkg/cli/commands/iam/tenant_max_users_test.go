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

package iam

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// The fake tenant t1 has a limit of 25 users.
func TestTenantUpdateCommand_MaxUsers(t *testing.T) {
	update := func(t *testing.T, args ...string) (*fakeIAMServer, error) {
		t.Helper()
		srv := &fakeIAMServer{}
		flags := startFakeIAM(t, srv)
		cmd := newTenantUpdateCommand(func() *cli.CommonFlags { return flags(cli.OutputFormatJSON) })
		cmd.SetArgs(append([]string{"--id", "t1"}, args...))
		return srv, cmd.Execute()
	}

	t.Run("zero removes the limit", func(t *testing.T) {
		srv, err := update(t, "--max-users", "0")
		require.NoError(t, err)
		req := srv.lastTenantUpdate.Load()
		require.NotNil(t, req)
		require.Equal(t, int32(0), req.GetSettings().GetMaxUsers())
		require.True(t, req.GetSettings().GetMfaRequired(), "the other settings are kept")
	})

	t.Run("left out keeps the limit", func(t *testing.T) {
		srv, err := update(t, "--name", "Acme Corp")
		require.NoError(t, err)
		require.Equal(t, int32(25), srv.lastTenantUpdate.Load().GetSettings().GetMaxUsers())
	})

	t.Run("negative is refused", func(t *testing.T) {
		srv, err := update(t, "--max-users", "-1")
		var refused *MessageError
		require.ErrorAs(t, err, &refused)
		require.Nil(t, srv.lastTenantUpdate.Load(), "no request is sent")
	})
}
