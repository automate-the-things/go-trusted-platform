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

//go:build integration

package iam

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// checkAdapters returns the CLI adapter and a gRPC adapter on the same daemon.
// The gRPC answer is what the command has to report.
func checkAdapters(t *testing.T, ctx context.Context) (*CLIAdapter, *GRPCAdapter) {
	t.Helper()

	cli := NewCLIAdapter()
	helpers.RequireAdapterSetup(t, "iam", "CLI", cli.Setup(ctx))
	t.Cleanup(func() { _ = cli.Teardown(context.Background()) })

	grpc := NewGRPCAdapter()
	helpers.RequireAdapterSetup(t, "iam", "gRPC", grpc.Setup(ctx))
	t.Cleanup(func() { _ = grpc.Teardown(context.Background()) })

	return cli, grpc
}

// TestIAMCLI_PermissionCheck checks that the command reports the decision the
// daemon gives, and that it reports none when the daemon gives none: the
// embedded IAM backend refuses the check.
func TestIAMCLI_PermissionCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cli, grpc := checkAdapters(t, ctx)

	for name, opts := range map[string]CheckPermissionOptions{
		"SubjectWithoutRoles": {
			TenantID:  DefaultTenantID(),
			SubjectID: "nobody",
			Action:    "admin",
			Resource:  "system",
		},
		"SubjectWithAttributes": {
			TenantID:   DefaultTenantID(),
			SubjectID:  "nobody",
			Action:     "read",
			Resource:   "secrets",
			Roles:      []string{"no-such-role"},
			Groups:     []string{"no-such-group"},
			Context:    map[string]string{"site": "lab"},
			Attributes: map[string]string{"team": "ops"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			want, wantErr := grpc.CheckPermission(ctx, opts)
			got, err := cli.CheckPermission(ctx, opts)

			if wantErr != nil {
				var cliErr *CLIAdapterError
				require.ErrorAs(t, err, &cliErr, "the daemon gave no decision: %v", wantErr)
				assert.Nil(t, got)
				assert.Contains(t, cliErr.Output, "no decision")
				assert.NotContains(t, cliErr.Output, `"allowed"`)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, want.Allowed, got.Allowed)
			assert.Equal(t, want.MatchedPolicy, got.MatchedPolicy)
			assert.Equal(t, want.MatchedRule, got.MatchedRule)
			assert.False(t, got.Allowed, "a subject that does not exist must not be allowed")
		})
	}
}

// TestIAMCLI_TokenVerify checks that the command refuses a token that is not
// valid with the daemon's reason and without repeating the token, from a file
// and from standard input. With IAM_TEST_TOKEN set it also verifies that token.
func TestIAMCLI_TokenVerify(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cli, grpc := checkAdapters(t, ctx)

	// sources gives the same token once in a file and once on standard input.
	sources := func(t *testing.T, token string) map[string]VerifyTokenOptions {
		t.Helper()
		file := filepath.Join(t.TempDir(), "TOKEN")
		require.NoError(t, os.WriteFile(file, []byte(token+"\n"), 0o600))
		return map[string]VerifyTokenOptions{
			"File":  {TokenFile: file},
			"Stdin": {Stdin: strings.NewReader(token + "\n")},
		}
	}

	t.Run("Invalid", func(t *testing.T) {
		notAToken := strings.Join([]string{"plain", "words", "and", "nothing", "else"}, "-")
		want, err := grpc.client.VerifyToken(ctx, &pb.VerifyIAMTokenRequest{Token: notAToken})
		require.NoError(t, err)
		require.False(t, want.GetValid())
		require.NotEmpty(t, want.GetReason())

		for name, opts := range sources(t, notAToken) {
			t.Run(name, func(t *testing.T) {
				got, err := cli.VerifyToken(ctx, opts)

				var cliErr *CLIAdapterError
				require.ErrorAs(t, err, &cliErr)
				assert.Nil(t, got)
				assert.Contains(t, cliErr.Output, want.GetReason())
				// Not assert.NotContains: its failure message prints both.
				assert.False(t, strings.Contains(cliErr.Output, notAToken), "the output repeats the token")
			})
		}
	})

	t.Run("Valid", func(t *testing.T) {
		token := GetTestToken()
		if token == "" {
			t.Skip("IAM_TEST_TOKEN is not set: the harness has no token issuer")
		}
		want, err := grpc.client.VerifyToken(ctx, &pb.VerifyIAMTokenRequest{Token: token})
		require.NoError(t, err)
		require.True(t, want.GetValid(), "IAM_TEST_TOKEN is refused: %s", want.GetReason())

		for name, opts := range sources(t, token) {
			t.Run(name, func(t *testing.T) {
				got, err := cli.VerifyToken(ctx, opts)
				require.NoError(t, err)
				assert.Equal(t, want.GetUserId(), got.Subject)
				assert.Equal(t, want.GetTenantId(), got.TenantID)
				assert.ElementsMatch(t, want.GetScopes(), got.Scopes)
				if want.GetExpiresAt() != 0 {
					assert.Equal(t, want.GetExpiresAt(), got.ExpiresAt.Unix())
				}
			})
		}
	})
}
