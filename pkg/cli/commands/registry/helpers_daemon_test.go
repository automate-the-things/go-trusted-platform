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

package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// errRegistryDown is the failure the fake daemon returns for every RPC a
// test arms to fail.
var errRegistryDown = status.Error(codes.Unavailable, "registry down")

// fakeRegistryServer is an in-process RegistryService the run functions
// reach over a real gRPC connection on a temporary Unix socket. It records
// what each RPC received and answers with what the test armed.
type fakeRegistryServer struct {
	platformv1.UnimplementedRegistryServiceServer

	mu sync.Mutex

	pushMetadata *platformv1.PushMetadata
	pushed       []byte
	pushResp     *platformv1.PushResponse
	pushErr      error

	pullReq   *platformv1.PullRequest
	pullResps []*platformv1.PullResponse
	pullErr   error

	listReq  *platformv1.ListArtifactsRequest
	listResp *platformv1.ListArtifactsResponse
	listErr  error

	inspectReq  *platformv1.InspectArtifactRequest
	inspectResp *platformv1.InspectArtifactResponse
	inspectErr  error

	deleteReq  *platformv1.DeleteArtifactRequest
	deleteResp *platformv1.DeleteArtifactResponse
	deleteErr  error

	statusResp *platformv1.RegistryStatusResponse
	statusErr  error
}

func (s *fakeRegistryServer) Push(stream grpc.ClientStreamingServer[platformv1.PushRequest, platformv1.PushResponse]) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		if md := req.GetMetadata(); md != nil {
			s.pushMetadata = md
		}
		s.pushed = append(s.pushed, req.GetChunk()...)
		s.mu.Unlock()
	}
	if s.pushErr != nil {
		return s.pushErr
	}
	return stream.SendAndClose(s.pushResp)
}

func (s *fakeRegistryServer) Pull(req *platformv1.PullRequest, stream grpc.ServerStreamingServer[platformv1.PullResponse]) error {
	s.mu.Lock()
	s.pullReq = req
	s.mu.Unlock()
	if s.pullErr != nil {
		return s.pullErr
	}
	for _, resp := range s.pullResps {
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeRegistryServer) List(_ context.Context, req *platformv1.ListArtifactsRequest) (*platformv1.ListArtifactsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listReq = req
	return s.listResp, s.listErr
}

func (s *fakeRegistryServer) Inspect(_ context.Context, req *platformv1.InspectArtifactRequest) (*platformv1.InspectArtifactResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inspectReq = req
	return s.inspectResp, s.inspectErr
}

func (s *fakeRegistryServer) Delete(_ context.Context, req *platformv1.DeleteArtifactRequest) (*platformv1.DeleteArtifactResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteReq = req
	return s.deleteResp, s.deleteErr
}

func (s *fakeRegistryServer) Status(context.Context, *platformv1.RegistryStatusRequest) (*platformv1.RegistryStatusResponse, error) {
	return s.statusResp, s.statusErr
}

// received returns a snapshot of what the server recorded, taken under its lock.
func (s *fakeRegistryServer) received() fakeRegistryServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fakeRegistryServer{
		pushMetadata: s.pushMetadata,
		pushed:       append([]byte(nil), s.pushed...),
		pullReq:      s.pullReq,
		listReq:      s.listReq,
		inspectReq:   s.inspectReq,
		deleteReq:    s.deleteReq,
	}
}

// startRegistryServer serves srv on a temporary Unix socket and returns a
// flags factory whose local context points the CLI at it.
func startRegistryServer(t *testing.T, srv *fakeRegistryServer) func(format cli.OutputFormat) *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(shortSocketDir(t), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterRegistryServiceServer(gs, srv)
	served := make(chan error, 1)
	go func() { served <- gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		if err := <-served; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})

	return func(format cli.OutputFormat) *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	}
}

// captureRegistryStdout runs f with os.Stdout redirected and returns what it wrote.
func captureRegistryStdout(t *testing.T, f func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	copied := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		_, copyErr := io.Copy(&buf, r)
		if copyErr != nil {
			buf.WriteString(copyErr.Error())
		}
		copied <- buf.Bytes()
	}()
	f()
	os.Stdout = orig
	require.NoError(t, w.Close())
	out := <-copied
	require.NoError(t, r.Close())
	return string(out)
}

func decodeRegistryJSON(t *testing.T, out string) map[string]any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.NewDecoder(bytes.NewBufferString(out)).Decode(&doc), "output: %q", out)
	return doc
}
