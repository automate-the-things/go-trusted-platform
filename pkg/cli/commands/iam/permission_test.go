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
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// checkIAMServer is an in-process PlatformIAMService that answers the
// permission check and the token verification, and keeps what it was asked.
type checkIAMServer struct {
	platformv1.UnimplementedPlatformIAMServiceServer
	decision  *platformv1.CheckIAMPermissionResponse
	verdict   *platformv1.VerifyIAMTokenResponse
	err       error
	permCalls []*platformv1.CheckIAMPermissionRequest
	tokens    []string
}

func (s *checkIAMServer) CheckPermission(_ context.Context, req *platformv1.CheckIAMPermissionRequest) (*platformv1.CheckIAMPermissionResponse, error) {
	s.permCalls = append(s.permCalls, req)
	if s.err != nil {
		return nil, s.err
	}
	return s.decision, nil
}

func (s *checkIAMServer) VerifyToken(_ context.Context, req *platformv1.VerifyIAMTokenRequest) (*platformv1.VerifyIAMTokenResponse, error) {
	s.tokens = append(s.tokens, req.GetToken())
	if s.err != nil {
		return nil, s.err
	}
	return s.verdict, nil
}

// runIAM runs `iam <args>` against srv on a unix socket and returns all it
// wrote: standard output, standard error, the log, and what Cobra wrote to
// its own two writers.
func runIAM(t *testing.T, srv *checkIAMServer, format cli.OutputFormat, stdin string, args ...string) (string, error) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterPlatformIAMServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	cmd := NewCommand(func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	})
	var cobraOut bytes.Buffer
	cmd.SetOut(&cobraOut)
	cmd.SetErr(&cobraOut)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)

	stderr, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	origStderr, origLog := os.Stderr, log.Writer()
	os.Stderr = stderr
	log.SetOutput(stderr)
	out, runErr := captureStdout(t, cmd.Execute)
	os.Stderr = origStderr
	log.SetOutput(origLog)
	require.NoError(t, stderr.Close())
	errOut, err := os.ReadFile(stderr.Name())
	require.NoError(t, err)
	return out + string(errOut) + cobraOut.String(), runErr
}

func permissionCheckArgs(extra ...string) []string {
	return append([]string{
		"permission", "check", "--tenant", "t1", "--subject", "u1",
		"--action", "read", "--resource", "devices/d1",
	}, extra...)
}

// TestPermissionCheck_AllowedAndDenied holds that both answers are printed
// with the policy and the rule that matched, and that a denied answer is a
// decision, so the command succeeds.
func TestPermissionCheck_AllowedAndDenied(t *testing.T) {
	for name, tc := range map[string]struct {
		decision *platformv1.CheckIAMPermissionResponse
		table    []string
		absent   string
	}{
		"allowed": {
			decision: &platformv1.CheckIAMPermissionResponse{Allowed: true, MatchedPolicy: "device-readers", MatchedRule: "read-devices", EvaluationTimeNs: 1500},
			table:    []string{"Access ALLOWED", "device-readers", "read-devices"},
			absent:   "DENIED",
		},
		"denied by a rule": {
			decision: &platformv1.CheckIAMPermissionResponse{MatchedPolicy: "lockdown", MatchedRule: "deny-all", Reason: "explicit deny"},
			table:    []string{"Access DENIED", "lockdown", "deny-all", "explicit deny"},
			absent:   "ALLOWED",
		},
		"denied with no match": {
			decision: &platformv1.CheckIAMPermissionResponse{},
			table:    []string{"Access DENIED", "none"},
			absent:   "ALLOWED",
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &checkIAMServer{decision: tc.decision}
			out, err := runIAM(t, srv, cli.OutputFormatTable, "", permissionCheckArgs()...)
			require.NoError(t, err)
			for _, want := range tc.table {
				assert.Contains(t, out, want)
			}
			assert.NotContains(t, out, tc.absent)

			require.Len(t, srv.permCalls, 1)
			req := srv.permCalls[0]
			assert.Equal(t, []string{"t1", "u1", "read", "devices/d1"},
				[]string{req.GetTenantId(), req.GetSubjectId(), req.GetAction(), req.GetResource()})

			out, err = runIAM(t, srv, cli.OutputFormatJSON, "", permissionCheckArgs()...)
			require.NoError(t, err)
			var got permissionDecision
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			assert.Equal(t, permissionDecision{
				Allowed:          tc.decision.GetAllowed(),
				MatchedPolicy:    tc.decision.GetMatchedPolicy(),
				MatchedRule:      tc.decision.GetMatchedRule(),
				Reason:           tc.decision.GetReason(),
				EvaluationTimeNs: tc.decision.GetEvaluationTimeNs(),
			}, got)
			assert.Contains(t, out, `"allowed"`, "a denied answer is written out, not left out")
		})
	}
}

// TestPermissionCheck_OptionalAttributes holds that the roles, groups,
// context and attributes given on the command line reach the server.
func TestPermissionCheck_OptionalAttributes(t *testing.T) {
	srv := &checkIAMServer{decision: &platformv1.CheckIAMPermissionResponse{Allowed: true}}
	_, err := runIAM(t, srv, cli.OutputFormatTable, "", permissionCheckArgs(
		"--roles", "admin,auditor", "--groups", "ops", "--request-context", "site=a", "--attributes", "level=2")...)
	require.NoError(t, err)
	require.Len(t, srv.permCalls, 1)
	req := srv.permCalls[0]
	assert.Equal(t, []string{"admin", "auditor"}, req.GetRoles())
	assert.Equal(t, []string{"ops"}, req.GetGroups())
	assert.Equal(t, map[string]string{"site": "a"}, req.GetContext())
	assert.Equal(t, map[string]string{"level": "2"}, req.GetAttributes())

	for _, flag := range []string{"--request-context", "--attributes"} {
		for _, bad := range []string{"level", "=2"} {
			_, err := runIAM(t, srv, cli.OutputFormatTable, "", permissionCheckArgs(flag, "a=1,"+bad)...)
			require.ErrorIs(t, err, ErrInvalidKeyValue{Flag: flag, Value: bad})
		}
	}
	assert.Len(t, srv.permCalls, 1, "a malformed list asks nothing")
}

// TestPermissionCheck_RequiredFlags holds that each of the four flags is
// required, left out or empty, and that nothing is asked without them.
func TestPermissionCheck_RequiredFlags(t *testing.T) {
	values := []struct {
		flag string
		want error
	}{
		{"--tenant", ErrMissingTenantID{}},
		{"--subject", ErrMissingSubjectID{}},
		{"--action", ErrMissingAction{}},
		{"--resource", ErrMissingResource{}},
	}
	for _, missing := range values {
		t.Run(missing.flag, func(t *testing.T) {
			srv := &checkIAMServer{decision: &platformv1.CheckIAMPermissionResponse{Allowed: true}}
			args := []string{"permission", "check"}
			for _, v := range values {
				if v.flag != missing.flag {
					args = append(args, v.flag, "x")
				}
			}
			_, err := runIAM(t, srv, cli.OutputFormatTable, "", args...)
			require.ErrorIs(t, err, missing.want)

			_, err = runIAM(t, srv, cli.OutputFormatTable, "", append(args, missing.flag, "")...)
			require.ErrorIs(t, err, missing.want)
			assert.Empty(t, srv.permCalls)
		})
	}
}

// TestPermissionCheck_DecisionPointUnreachable holds that a server that
// cannot reach its decision point gives an error, never a decision.
func TestPermissionCheck_DecisionPointUnreachable(t *testing.T) {
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		t.Run(string(format), func(t *testing.T) {
			srv := &checkIAMServer{err: status.Error(codes.Unavailable, "policy decision point not reachable")}
			out, err := runIAM(t, srv, format, "", permissionCheckArgs()...)
			require.ErrorContains(t, err, "policy decision point not reachable")
			for _, word := range []string{"ALLOWED", "DENIED", "allowed"} {
				assert.NotContains(t, out, word)
			}
		})
	}
}

// TestPermissionCheck_InvalidOutputFormat holds that an unknown format is an
// error.
func TestPermissionCheck_InvalidOutputFormat(t *testing.T) {
	srv := &checkIAMServer{decision: &platformv1.CheckIAMPermissionResponse{Allowed: true}}
	_, err := runIAM(t, srv, cli.OutputFormat("xml"), "", permissionCheckArgs()...)
	require.Error(t, err)
}
