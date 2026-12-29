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
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeToken returns a text of three long parts, as a token has, made at run
// time from plain words.
func fakeToken() string {
	return strings.Join([]string{
		strings.Repeat("first", 5), strings.Repeat("second", 5), strings.Repeat("third", 5),
	}, ".")
}

func writeTokenFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "TOKEN")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func validVerdict() *platformv1.VerifyIAMTokenResponse {
	return &platformv1.VerifyIAMTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", Scopes: []string{"iam:get", "iam:list"},
		ExpiresAt: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).Unix(),
	}
}

// TestTokenVerify_ReadsFileOrStdin holds that the token comes from the file or
// from standard input, without the white space around it, and that the
// subject, tenant, scopes and expiry are printed.
func TestTokenVerify_ReadsFileOrStdin(t *testing.T) {
	for name, src := range map[string]struct{ file, stdin string }{
		"file":           {file: writeTokenFile(t, fakeToken()+"\n")},
		"standard input": {file: "-", stdin: fakeToken() + "\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &checkIAMServer{verdict: validVerdict()}
			out, err := runIAM(t, srv, cli.OutputFormatTable, src.stdin, "token", "verify", "--token-file", src.file)
			require.NoError(t, err)
			assert.Equal(t, []string{fakeToken()}, srv.tokens)
			for _, want := range []string{"u1", "t1", "iam:get, iam:list", "2030-01-02T03:04:05Z"} {
				assert.Contains(t, out, want)
			}

			out, err = runIAM(t, srv, cli.OutputFormatJSON, src.stdin, "token", "verify", "--token-file", src.file)
			require.NoError(t, err)
			assert.JSONEq(t, `{"subject":"u1","tenant_id":"t1","scopes":["iam:get","iam:list"],"expires_at":"2030-01-02T03:04:05Z"}`, out)
		})
	}

	t.Run("no scopes and no expiry", func(t *testing.T) {
		srv := &checkIAMServer{verdict: &platformv1.VerifyIAMTokenResponse{Valid: true, UserId: "u1", TenantId: "t1"}}
		out, err := runIAM(t, srv, cli.OutputFormatJSON, fakeToken(), "token", "verify", "--token-file", "-")
		require.NoError(t, err)
		assert.JSONEq(t, `{"subject":"u1","tenant_id":"t1","scopes":[]}`, out)
	})
}

// TestTokenVerify_NoToken holds the typed errors of a token that cannot be
// read, and that the server is not asked then.
func TestTokenVerify_NoToken(t *testing.T) {
	srv := &checkIAMServer{verdict: validVerdict()}
	run := func(stdin string, args ...string) error {
		t.Helper()
		_, err := runIAM(t, srv, cli.OutputFormatTable, stdin, append([]string{"token", "verify"}, args...)...)
		return err
	}

	require.ErrorIs(t, run(""), ErrMissingTokenFile{})
	require.ErrorIs(t, run(" \n", "--token-file", "-"), ErrEmptyToken{})
	require.ErrorIs(t, run("", "--token-file", writeTokenFile(t, "")), ErrEmptyToken{})
	require.ErrorIs(t, run(strings.Repeat("a", maxTokenBytes+1), "--token-file", "-"), ErrTokenTooLarge{MaxBytes: maxTokenBytes})

	var readErr *ErrTokenFileRead
	err := run("", "--token-file", filepath.Join(t.TempDir(), "absent"))
	require.ErrorAs(t, err, &readErr)
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.ErrorAs(t, run("", "--token-file", t.TempDir()), &readErr, "a directory is no token file")

	assert.Empty(t, srv.tokens)
}

// TestTokenVerify_InvalidIsAnErrorWithTheReason holds that a rejected token
// ends the command with an error that holds the reason, in every output
// format, and that nothing the reply says about the token is printed.
func TestTokenVerify_InvalidIsAnErrorWithTheReason(t *testing.T) {
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		for _, reason := range []string{"expired", "bad_signature", ""} {
			t.Run(string(format)+"/"+reason, func(t *testing.T) {
				verdict := validVerdict()
				verdict.Valid = false
				verdict.Reason = reason
				verdict.UserId = "claimed-subject"
				out, err := runIAM(t, &checkIAMServer{verdict: verdict}, format, fakeToken(), "token", "verify", "--token-file", "-")

				var invalid ErrTokenInvalid
				require.ErrorAs(t, err, &invalid)
				assert.Equal(t, reason, invalid.Reason)
				if reason == "" {
					assert.ErrorContains(t, err, "no reason")
				} else {
					assert.ErrorContains(t, err, reason)
				}
				assert.NotContains(t, out, "claimed-subject")
			})
		}
	}

	t.Run("the server cannot verify", func(t *testing.T) {
		srv := &checkIAMServer{err: status.Error(codes.Unavailable, "no token verifier is configured")}
		_, err := runIAM(t, srv, cli.OutputFormatTable, fakeToken(), "token", "verify", "--token-file", "-")
		require.ErrorContains(t, err, "no token verifier is configured")
		assert.Equal(t, codes.Unavailable, status.Code(err))
	})
}

// TestTokenVerify_TokenIsNotEchoed reads standard output, standard error, the
// log and the error of each way the command can end: none holds the token or a
// part of it, even when the server's answer repeats it.
func TestTokenVerify_TokenIsNotEchoed(t *testing.T) {
	token := fakeToken()
	for name, tc := range map[string]struct {
		srv   *checkIAMServer
		args  []string
		fails bool
	}{
		"valid":                       {srv: &checkIAMServer{verdict: validVerdict()}, args: []string{"--token-file", "-"}},
		"rejected":                    {srv: &checkIAMServer{verdict: &platformv1.VerifyIAMTokenResponse{Reason: "malformed: " + token}}, args: []string{"--token-file", "-"}, fails: true},
		"server error with the token": {srv: &checkIAMServer{err: status.Error(codes.Internal, "cannot parse "+token)}, args: []string{"--token-file", "-"}, fails: true},
		"server error with a part":    {srv: &checkIAMServer{err: status.Error(codes.Internal, "bad part "+strings.Split(token, ".")[1])}, args: []string{"--token-file", "-"}, fails: true},
		"token in place of the file":  {srv: &checkIAMServer{}, args: []string{"--token-file", token}, fails: true},
		"token as an argument":        {srv: &checkIAMServer{}, args: []string{token}, fails: true},
	} {
		for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
			t.Run(name+"/"+string(format), func(t *testing.T) {
				out, err := runIAM(t, tc.srv, format, token, append([]string{"token", "verify"}, tc.args...)...)
				if tc.fails {
					require.Error(t, err)
					out += err.Error()
				} else {
					require.NoError(t, err)
					var got map[string]any
					if format == cli.OutputFormatJSON {
						require.NoError(t, json.Unmarshal([]byte(out), &got))
					}
				}
				require.NotEmpty(t, out)
				for _, part := range strings.Split(token, ".") {
					assert.NotContains(t, out, part)
				}
			})
		}
	}
}

// TestTokenVerify_InvalidOutputFormat holds that an unknown format is an
// error.
func TestTokenVerify_InvalidOutputFormat(t *testing.T) {
	_, err := runIAM(t, &checkIAMServer{verdict: validVerdict()}, cli.OutputFormat("xml"), fakeToken(), "token", "verify", "--token-file", "-")
	require.Error(t, err)
}
