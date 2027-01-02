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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// stopOptionsMockOrchestrator adds the VMStopper capability to
// grpcMockOrchestrator and records the options each stop carried.
type stopOptionsMockOrchestrator struct {
	*grpcMockOrchestrator

	opts []compute.StopOptions
}

var _ compute.VMStopper = (*stopOptionsMockOrchestrator)(nil)

func (m *stopOptionsMockOrchestrator) StopWithOptions(ctx context.Context, instanceID string, opts compute.StopOptions) error {
	m.opts = append(m.opts, opts)
	return nil
}

func newStopOptionsComputeService() (*ComputeGRPCService, *stopOptionsMockOrchestrator) {
	orchestrator := &stopOptionsMockOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator()}
	return NewComputeGRPCService(logging.DefaultLogger(), orchestrator), orchestrator
}

func TestComputeGRPCService_StopVM_OptionsReachOrchestrator(t *testing.T) {
	tests := []struct {
		name string
		req  *platformv1.StopVMRequest
		want compute.StopOptions
	}{
		{name: "default", req: &platformv1.StopVMRequest{Id: "vm-1"}, want: compute.StopOptions{}},
		{name: "force", req: &platformv1.StopVMRequest{Id: "vm-1", Force: true}, want: compute.StopOptions{Force: true}},
		{
			name: "timeout",
			req:  &platformv1.StopVMRequest{Id: "vm-1", TimeoutSeconds: 90},
			want: compute.StopOptions{Timeout: 90 * time.Second},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, orchestrator := newStopOptionsComputeService()

			resp, err := svc.StopVM(context.Background(), tt.req)
			require.NoError(t, err)
			assert.True(t, resp.GetStatus().GetSuccess())
			assert.Equal(t, []compute.StopOptions{tt.want}, orchestrator.opts)
		})
	}
}

func TestComputeGRPCService_StopVM_BadOptionsRefused(t *testing.T) {
	tests := []struct {
		name string
		req  *platformv1.StopVMRequest
	}{
		{name: "force with timeout", req: &platformv1.StopVMRequest{Id: "vm-1", Force: true, TimeoutSeconds: 10}},
		{name: "timeout over the maximum", req: &platformv1.StopVMRequest{Id: "vm-1", TimeoutSeconds: 3601}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, orchestrator := newStopOptionsComputeService()

			_, err := svc.StopVM(context.Background(), tt.req)
			assertStatusCode(t, err, codes.InvalidArgument)
			assert.Empty(t, orchestrator.opts, "a refused stop must not reach the orchestrator")
		})
	}
}

// An orchestrator that cannot honour stop options refuses them instead of
// taking a default stop the caller did not ask for.
func TestComputeGRPCService_StopVM_OptionsUnsupported(t *testing.T) {
	orchestrator := newGRPCMockOrchestrator()
	stopped := false
	orchestrator.stopFunc = func(ctx context.Context, instanceID string) error {
		stopped = true
		return nil
	}
	svc := NewComputeGRPCService(logging.DefaultLogger(), orchestrator)

	_, err := svc.StopVM(context.Background(), &platformv1.StopVMRequest{Id: "vm-1", Force: true})
	assertStatusCode(t, err, codes.FailedPrecondition)
	assert.False(t, stopped)
}

func TestComputeGRPCService_RebootVM_ForceReachesOrchestrator(t *testing.T) {
	svc, orchestrator := newStopOptionsComputeService()
	started := ""
	orchestrator.startFunc = func(ctx context.Context, instanceID string) error {
		started = instanceID
		return nil
	}

	resp, err := svc.RebootVM(context.Background(), &platformv1.RebootVMRequest{Id: "vm-1", Force: true})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Equal(t, []compute.StopOptions{{Force: true}}, orchestrator.opts)
	assert.Equal(t, "vm-1", started)
}

// A reboot whose caller gives up during the stop half answers the status of a
// spent context, starts nothing, logs how long the stop half took, and leaves
// a VM that can be deleted.
func TestComputeGRPCService_RebootVM_CallerGoneDuringStop(t *testing.T) {
	orchestrator := newGRPCMockOrchestrator()
	orchestrator.instances["vm-1"] = &compute.Instance{ID: "vm-1", State: compute.StateRunning}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orchestrator.stopFunc = func(context.Context, string) error {
		cancel()
		orchestrator.instances["vm-1"].State = compute.StateStopped
		return nil
	}
	started := false
	orchestrator.startFunc = func(context.Context, string) error {
		started = true
		return nil
	}
	var logs bytes.Buffer
	svc := NewComputeGRPCService(logging.NewLogger(slog.LevelInfo, &logs), orchestrator)

	_, err := svc.RebootVM(ctx, &platformv1.RebootVMRequest{Id: "vm-1"})
	assertStatusCode(t, err, codes.Canceled)
	assert.ErrorContains(t, err, "the instance is stopped and was not started again")
	assert.False(t, started, "nothing is started for a caller that is gone")
	assert.Regexp(t, `"vm_id":"vm-1","stop_duration":"[^"]+","start_duration":"0s"`, logs.String())

	_, err = svc.DeleteVM(context.Background(), &platformv1.DeleteVMRequest{Id: "vm-1"})
	require.NoError(t, err)
}

// A reboot logs the VM and how long each half took.
func TestComputeGRPCService_RebootVM_LogsBothHalves(t *testing.T) {
	orchestrator := newGRPCMockOrchestrator()
	orchestrator.stopFunc = func(context.Context, string) error { return nil }
	orchestrator.startFunc = func(context.Context, string) error { return nil }
	var logs bytes.Buffer
	svc := NewComputeGRPCService(logging.NewLogger(slog.LevelInfo, &logs), orchestrator)

	_, err := svc.RebootVM(context.Background(), &platformv1.RebootVMRequest{Id: "vm-1"})
	require.NoError(t, err)
	assert.Regexp(t, `"msg":"VM rebooted","vm_id":"vm-1","stop_duration":"[^"]+","start_duration":"[^"]+"`, logs.String())
}

// Every VM verb answers a spent context with that context's status.
func TestVMOpsErrToStatus_SpentContext(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want codes.Code
	}{
		{err: context.Canceled, want: codes.Canceled},
		{err: context.DeadlineExceeded, want: codes.DeadlineExceeded},
	} {
		t.Run(tt.want.String(), func(t *testing.T) {
			wrapped := &compute.WrappedError{Msg: "verb", Err: tt.err}
			assertStatusCode(t, vmOpsErrToStatus(wrapped), tt.want)
			assertStatusCode(t, vmLifecycleStatus("start", wrapped), tt.want)
		})
	}
}

func TestComputeGRPCService_RebootVM_ForceUnsupported(t *testing.T) {
	orchestrator := newGRPCMockOrchestrator()
	started := false
	orchestrator.startFunc = func(ctx context.Context, instanceID string) error {
		started = true
		return nil
	}
	svc := NewComputeGRPCService(logging.DefaultLogger(), orchestrator)

	_, err := svc.RebootVM(context.Background(), &platformv1.RebootVMRequest{Id: "vm-1", Force: true})
	assertStatusCode(t, err, codes.FailedPrecondition)
	assert.False(t, started, "a refused reboot must not start the instance")
}
