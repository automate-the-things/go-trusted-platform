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

package compute

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// fakeComputeServer is an in-process ComputeService. It records the last
// request of each VM call and fails every call when fail is set.
type fakeComputeServer struct {
	platformv1.UnimplementedComputeServiceServer

	fail bool

	createReq  *platformv1.CreateVMRequest
	getReq     *platformv1.GetVMRequest
	listReq    *platformv1.ListVMsRequest
	deleteReq  *platformv1.DeleteVMRequest
	startReq   *platformv1.StartVMRequest
	stopReq    *platformv1.StopVMRequest
	migrateReq *platformv1.MigrateVMRequest

	getErr error // when set, GetVM fails with this error

	deleteStatus *platformv1.Status

	refuse string // when set, StartVM and StopVM answer without success and with this message
}

var errFakeCompute = status.Error(codes.Internal, "fake compute failure")

func (s *fakeComputeServer) CreateVM(_ context.Context, in *platformv1.CreateVMRequest) (*platformv1.CreateVMResponse, error) {
	s.createReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.CreateVMResponse{Vm: &platformv1.VM{Id: "vm-new", Config: in.GetConfig()}}, nil
}

func (s *fakeComputeServer) GetVM(_ context.Context, in *platformv1.GetVMRequest) (*platformv1.GetVMResponse, error) {
	s.getReq = in
	if s.getErr != nil {
		return nil, s.getErr
	}
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.GetVMResponse{Vm: &platformv1.VM{Id: in.GetId(), Config: &platformv1.VMConfig{Name: "web"}}}, nil
}

func (s *fakeComputeServer) ListVMs(_ context.Context, in *platformv1.ListVMsRequest) (*platformv1.ListVMsResponse, error) {
	s.listReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.ListVMsResponse{Vms: []*platformv1.VM{{Id: "vm-1", Config: &platformv1.VMConfig{Name: "web"}}}}, nil
}

func (s *fakeComputeServer) DeleteVM(_ context.Context, in *platformv1.DeleteVMRequest) (*platformv1.DeleteVMResponse, error) {
	s.deleteReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.DeleteVMResponse{Status: s.deleteStatus}, nil
}

func (s *fakeComputeServer) StartVM(_ context.Context, in *platformv1.StartVMRequest) (*platformv1.StartVMResponse, error) {
	s.startReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.StartVMResponse{Status: &platformv1.Status{Success: s.refuse == "", Message: s.refuse}}, nil
}

func (s *fakeComputeServer) StopVM(_ context.Context, in *platformv1.StopVMRequest) (*platformv1.StopVMResponse, error) {
	s.stopReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.StopVMResponse{Status: &platformv1.Status{Success: s.refuse == "", Message: s.refuse}}, nil
}

func (s *fakeComputeServer) MigrateVM(_ context.Context, in *platformv1.MigrateVMRequest) (*platformv1.MigrateVMResponse, error) {
	s.migrateReq = in
	if s.fail {
		return nil, errFakeCompute
	}
	return &platformv1.MigrateVMResponse{}, nil
}

// fakeEmbeddedHost hosts the fake ComputeService for an embedded context.
type fakeEmbeddedHost struct {
	reg     *embedded.ServiceRegistry
	stopped bool
}

func (h *fakeEmbeddedHost) Services() *embedded.ServiceRegistry { return h.reg }

func (h *fakeEmbeddedHost) Stop(context.Context) error {
	h.stopped = true
	return nil
}

// embeddedFlags returns flags whose context is embedded and served by srv.
func embeddedFlags(srv *fakeComputeServer, format cli.OutputFormat) (*cli.CommonFlags, *fakeEmbeddedHost) {
	host := &fakeEmbeddedHost{reg: &embedded.ServiceRegistry{Compute: srv}}
	flags := &cli.CommonFlags{
		OutputFormat: format,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "embedded-test", Type: cli.ContextTypeEmbedded}, nil
		},
		StartEmbedded: func(context.Context, *cli.Context) (cli.EmbeddedHost, error) {
			return host, nil
		},
	}
	return flags, host
}

var allFormats = []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML}

func assertOperationFailed(t *testing.T, err error, operation string) {
	t.Helper()
	var opErr ErrVMOperationFailed
	if !errors.As(err, &opErr) {
		t.Fatalf("expected ErrVMOperationFailed, got %T: %v", err, err)
	}
	if opErr.Operation != operation {
		t.Errorf("operation = %q, want %q", opErr.Operation, operation)
	}
}

func assertInvalidOutputFormat(t *testing.T, err error) {
	t.Helper()
	var fmtErr cli.ErrInvalidOutputFormat
	if !errors.As(err, &fmtErr) {
		t.Fatalf("expected ErrInvalidOutputFormat, got %T: %v", err, err)
	}
}
