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

package tenant

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestTenantVerbs_LookupFailureKeepsTheCause asserts that a refused name
// lookup is reported as the verb failing with the server's status, and not
// as an unknown tenant.
func TestTenantVerbs_LookupFailureKeepsTheCause(t *testing.T) {
	verbs := map[string]func(*cli.CommonFlags) error{
		"suspend": func(f *cli.CommonFlags) error { return runTenantSuspend(f, "acme") },
		"resume":  func(f *cli.CommonFlags) error { return runTenantResume(f, "acme") },
		"update": func(f *cli.CommonFlags) error {
			return runTenantUpdate(f, "acme", &updateTenantOptions{DisplayName: "Acme"})
		},
		"usage":  func(f *cli.CommonFlags) error { return runTenantUsage(f, "acme") },
		"delete": func(f *cli.CommonFlags) error { return runTenantDelete(f, "acme", true) },
		"barrier init": func(f *cli.CommonFlags) error {
			return runBarrierInit(secretCmd("pass"), f, "acme", &barrierSecretFlags{passphraseFile: stdinPath}, 0, 0)
		},
		"barrier unseal": func(f *cli.CommonFlags) error {
			return runBarrierUnseal(secretCmd("pass"), f, "acme", &barrierSecretFlags{passphraseFile: stdinPath})
		},
		"barrier seal":   func(f *cli.CommonFlags) error { return runBarrierSeal(f, "acme") },
		"barrier status": func(f *cli.CommonFlags) error { return runBarrierStatus(f, "acme") },
	}
	for name, run := range verbs {
		t.Run(name, func(t *testing.T) {
			err := run(startShowServer(t, status.Error(codes.PermissionDenied, "denied")))
			var nf ErrTenantNotFound
			assert.False(t, errors.As(err, &nf), "a refused lookup is not an unknown tenant: %v", err)
			var opErr ErrOperationFailed
			require.True(t, errors.As(err, &opErr), "got %v", err)
			assert.Equal(t, name, opErr.Operation)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

// TestTenantQuotas_LookupFailureKeepsTheCause asserts that each quota command
// reports a refused name lookup as its own failure with the server's status,
// and only a not-found answer as an unknown tenant.
func TestTenantQuotas_LookupFailureKeepsTheCause(t *testing.T) {
	commands := map[string]func(*cli.CommonFlags) error{
		"quotas get": func(f *cli.CommonFlags) error { return runQuotasGet(f, "acme") },
		"quotas set": func(f *cli.CommonFlags) error {
			return runQuotasSet(f, "acme", &quotasSetOptions{MaxVMs: 1, setMaxVMs: true})
		},
		"quotas check": func(f *cli.CommonFlags) error { return runQuotasCheck(f, "acme", "vms", 1) },
	}
	for name, run := range commands {
		t.Run(name, func(t *testing.T) {
			err := run(startShowServer(t, status.Error(codes.PermissionDenied, "denied")))
			var nf ErrTenantNotFound
			assert.False(t, errors.As(err, &nf), "a refused lookup is not an unknown tenant: %v", err)
			var opErr ErrOperationFailed
			require.True(t, errors.As(err, &opErr), "got %v", err)
			assert.Equal(t, name, opErr.Operation)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))

			err = run(startShowServer(t, status.Error(codes.NotFound, "no such tenant")))
			require.True(t, errors.As(err, &nf), "got %v", err)
			assert.Equal(t, "acme", nf.Name)
		})
	}
}
