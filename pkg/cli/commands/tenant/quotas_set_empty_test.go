// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package tenant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// maxVMsOf returns the VM limit the server holds for a tenant.
func maxVMsOf(t *testing.T, srv *inProcTenantServer, name string) int64 {
	t.Helper()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	held, err := srv.byName(name)
	require.NoError(t, err)
	return held.GetComputeQuota().GetMaxVms()
}

// TestQuotasSet_NoLimitIsRefused: "quotas set <tenant>" with no --max-* flag
// changes nothing, so it must not report that the quotas were updated.
func TestQuotasSet_NoLimitIsRefused(t *testing.T) {
	srv, flags := startTenantServer(t)

	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON} {
		name := "acme-" + string(format)
		f := flags(format)
		require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: name, MaxVMs: 5}))

		cmd := newQuotasSetCommand(func() *cli.CommonFlags { return f })
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs([]string{name})

		var invalid ErrInvalidArguments
		require.ErrorAs(t, cmd.Execute(), &invalid)
		assert.EqualValues(t, 5, maxVMsOf(t, srv, name))
	}
}

// TestQuotasSet_ZeroIsALimit: a limit given as 0 is a change to send, not a
// missing one.
func TestQuotasSet_ZeroIsALimit(t *testing.T) {
	srv, flags := startTenantServer(t)
	f := flags(cli.OutputFormatTable)
	require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: "acme", MaxVMs: 5}))

	cmd := newQuotasSetCommand(func() *cli.CommonFlags { return f })
	cmd.SetArgs([]string{"acme", "--max-vms", "0"})

	require.NoError(t, cmd.Execute())
	assert.EqualValues(t, 0, maxVMsOf(t, srv, "acme"))
}

// TestQuotasSet_UnknownTenant: with a limit given, the tenant is looked up and
// an unknown one is refused.
func TestQuotasSet_UnknownTenant(t *testing.T) {
	_, flags := startTenantServer(t)
	f := flags(cli.OutputFormatTable)

	var notFound ErrTenantNotFound
	require.ErrorAs(t, runQuotasSet(f, "ghost", &quotasSetOptions{MaxVMs: 1, setMaxVMs: true}), &notFound)
}
