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
	"context"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// membershipCall is one membership request as the server received it.
type membershipCall struct {
	rpc, tenantID, groupID, userID string
}

// inProcIAMServer records the group membership requests it receives over a
// Unix socket; err, when set, is its answer to each of them.
type inProcIAMServer struct {
	platformv1.UnimplementedPlatformIAMServiceServer

	mu    sync.Mutex
	err   error
	calls []membershipCall
}

func (s *inProcIAMServer) record(call membershipCall) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
	return s.err
}

func (s *inProcIAMServer) recorded() []membershipCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]membershipCall(nil), s.calls...)
}

func (s *inProcIAMServer) AddGroupMember(_ context.Context, r *platformv1.AddGroupMemberRequest) (*platformv1.AddGroupMemberResponse, error) {
	if err := s.record(membershipCall{"add", r.GetTenantId(), r.GetGroupId(), r.GetUserId()}); err != nil {
		return nil, err
	}
	return &platformv1.AddGroupMemberResponse{}, nil
}

func (s *inProcIAMServer) RemoveGroupMember(_ context.Context, r *platformv1.RemoveGroupMemberRequest) (*platformv1.RemoveGroupMemberResponse, error) {
	if err := s.record(membershipCall{"remove", r.GetTenantId(), r.GetGroupId(), r.GetUserId()}); err != nil {
		return nil, err
	}
	return &platformv1.RemoveGroupMemberResponse{}, nil
}

// serveInProcIAM starts srv on a Unix socket and returns a builder of the
// flags that point the CLI at it.
func serveInProcIAM(t *testing.T, srv *inProcIAMServer) func(format cli.OutputFormat) func() *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)

	gs := grpc.NewServer()
	platformv1.RegisterPlatformIAMServiceServer(gs, srv)
	served := make(chan error, 1)
	go func() { served <- gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		// Stop can win the race with Serve when no RPC was made.
		if err := <-served; err != nil {
			require.ErrorIs(t, err, grpc.ErrServerStopped)
		}
	})

	return func(format cli.OutputFormat) func() *cli.CommonFlags {
		return func() *cli.CommonFlags {
			return &cli.CommonFlags{
				OutputFormat: format,
				NoColor:      true,
				GetContext: func() (*cli.Context, error) {
					return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
				},
			}
		}
	}
}

// membershipCommands are the two commands and the RPC each one must send.
var membershipCommands = []struct {
	rpc string
	new func(getFlags func() *cli.CommonFlags) *cobra.Command
}{
	{"add", newGroupAddMemberCommand},
	{"remove", newGroupRemoveMemberCommand},
}

func executeQuiet(cmd *cobra.Command, args ...string) error {
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	return cmd.Execute()
}

func TestGroupMembership_SendsTheRequest(t *testing.T) {
	for _, tc := range membershipCommands {
		for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON} {
			t.Run(tc.rpc+"/"+string(format), func(t *testing.T) {
				srv := &inProcIAMServer{}
				flags := serveInProcIAM(t, srv)

				require.NoError(t, executeQuiet(tc.new(flags(format)), "tenant-1", "group-1", "user-1"))
				assert.Equal(t, []membershipCall{{tc.rpc, "tenant-1", "group-1", "user-1"}}, srv.recorded())
			})
		}
	}
}

func TestGroupMembership_ReturnsTheRefusalOfTheServer(t *testing.T) {
	const refusal = "this backend keeps no groups"
	for _, tc := range membershipCommands {
		t.Run(tc.rpc, func(t *testing.T) {
			srv := &inProcIAMServer{err: status.Error(codes.Unimplemented, refusal)}
			flags := serveInProcIAM(t, srv)

			err := executeQuiet(tc.new(flags(cli.OutputFormatTable)), "tenant-1", "group-1", "user-1")
			require.ErrorContains(t, err, refusal)
			assert.Len(t, srv.recorded(), 1)
		})
	}
}

func TestGroupMembership_EmptyIDSendsNothing(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want error
	}{
		{"tenant", []string{"", "group-1", "user-1"}, ErrMissingTenantID{}},
		{"group", []string{"tenant-1", "", "user-1"}, ErrMissingGroupID{}},
		{"user", []string{"tenant-1", "group-1", ""}, ErrMissingUserID{}},
	}
	for _, tc := range membershipCommands {
		for _, c := range cases {
			t.Run(tc.rpc+"/"+c.name, func(t *testing.T) {
				srv := &inProcIAMServer{}
				flags := serveInProcIAM(t, srv)

				err := executeQuiet(tc.new(flags(cli.OutputFormatTable)), c.args...)
				require.Error(t, err)
				assert.IsType(t, c.want, err)
				assert.Empty(t, srv.recorded())
			})
		}
	}
}

func TestGroupMembership_NoContext(t *testing.T) {
	for _, tc := range membershipCommands {
		t.Run(tc.rpc, func(t *testing.T) {
			assertNoCtxErr(t, executeQuiet(tc.new(noCtxFlags), "tenant-1", "group-1", "user-1"))
		})
	}
}
