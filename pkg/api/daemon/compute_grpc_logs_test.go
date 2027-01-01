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
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// vmLogOrchestrator answers a page of a VM's log with a fixed page or error
// and keeps the request.
type vmLogOrchestrator struct {
	*grpcMockOrchestrator
	page *compute.VMLogPage
	err  error
	got  compute.VMLogRequest
}

func (o *vmLogOrchestrator) ReadVMLogs(_ context.Context, _ string, req compute.VMLogRequest) (*compute.VMLogPage, error) {
	o.got = req
	return o.page, o.err
}

// logPodman is a backend with one running container and its output.
type logPodman struct {
	container.PodmanBackend
	started        time.Time
	stdout, stderr string
}

const logContainerID = "container-1"

func (p *logPodman) state() *container.PodmanContainer {
	started := p.started
	return &container.PodmanContainer{ID: logContainerID, State: "running", StartedAt: &started}
}

func (p *logPodman) CreateContainer(context.Context, *container.PodmanContainerConfig) (*container.PodmanContainer, error) {
	return p.state(), nil
}

func (p *logPodman) InspectContainer(context.Context, string) (*container.PodmanContainer, error) {
	return p.state(), nil
}

func (p *logPodman) GetContainerLogs(context.Context, string, bool, *time.Time) (*container.PodmanContainerLogs, error) {
	return &container.PodmanContainerLogs{ContainerID: logContainerID, Stdout: []byte(p.stdout), Stderr: []byte(p.stderr)}, nil
}

// containerLogOrchestrator reads pages with the production page reader.
type containerLogOrchestrator struct {
	*grpcMockOrchestrator
	engine *container.Orchestrator
}

func (o *containerLogOrchestrator) ReadLogs(ctx context.Context, id string, req container.LogPageRequest) (*compute.VMLogPage, error) {
	return o.engine.ReadLogs(ctx, id, req)
}

func newContainerLogService(t *testing.T) (*ComputeGRPCService, *logPodman) {
	t.Helper()
	backend := &logPodman{started: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)}
	return NewComputeGRPCService(logging.DefaultLogger(), newContainerLogOrchestrator(t, backend)), backend
}

func newContainerLogOrchestrator(t *testing.T, backend container.PodmanBackend) *containerLogOrchestrator {
	t.Helper()
	engine, err := container.NewOrchestrator(container.OrchestratorConfig{Logger: slog.New(slog.DiscardHandler)}, container.WithPodmanBackend(backend))
	require.NoError(t, err)
	_, err = engine.Create(t.Context(), &container.OrchestratorContainerSpec{Name: "logs", Image: "alpine:latest"})
	require.NoError(t, err)
	return &containerLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator(), engine: engine}
}

func logMessages(entries []*platformv1.LogEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.GetMessage())
	}
	return out
}

func TestReadVMLogs_NotFoundAndMissingID(t *testing.T) {
	orch := &vmLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator()}
	svc := NewComputeGRPCService(logging.DefaultLogger(), orch)
	id := &platformv1.ReadVMLogsRequest{Id: "vm-1"}

	for _, tt := range []struct {
		name string
		svc  *ComputeGRPCService
		req  *platformv1.ReadVMLogsRequest
		err  error
		want codes.Code
		text string
	}{
		{"missing id", svc, &platformv1.ReadVMLogsRequest{}, nil, codes.InvalidArgument, "VM ID is required"},
		{"unknown VM", svc, id, compute.ErrInstanceNotFound, codes.NotFound, ""},
		{"bad request", svc, id, compute.ErrInvalidLogRequest, codes.InvalidArgument, ""},
		{"position gone", svc, id, &compute.LogPositionGoneError{Oldest: "first-place"}, codes.OutOfRange, "first-place"},
		{"no log", svc, id, compute.ErrVMLogsUnavailable, codes.FailedPrecondition, ""},
		{"bad since", svc, &platformv1.ReadVMLogsRequest{Id: "vm-1", Since: &timestamppb.Timestamp{Nanos: -1}}, nil, codes.InvalidArgument, "since"},
		{"bad until", svc, &platformv1.ReadVMLogsRequest{Id: "vm-1", Until: &timestamppb.Timestamp{Nanos: -1}}, nil, codes.InvalidArgument, "until"},
		{"no orchestrator", createTestComputeServiceNoOrchestrator(t), id, nil, codes.FailedPrecondition, ""},
		{"no VM logs", NewComputeGRPCService(logging.DefaultLogger(), newGRPCMockOrchestrator()), id, nil, codes.FailedPrecondition, "not supported"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			orch.err = tt.err
			resp, err := tt.svc.ReadVMLogs(t.Context(), tt.req)
			assert.Nil(t, resp)
			assert.Equal(t, tt.want, status.Code(err), "%v", err)
			assert.ErrorContains(t, err, tt.text)
		})
	}
}

func TestLogPositionGone_IsInTheErrorDetails(t *testing.T) {
	gone := fmt.Errorf("read: %w", &compute.LogPositionGoneError{Oldest: "first-place"})
	for name, toStatus := range map[string]func(error) error{
		"vm":        vmOpsErrToStatus,
		"container": containerLogsErrToStatus,
	} {
		t.Run(name, func(t *testing.T) {
			st := status.Convert(toStatus(gone))
			assert.Equal(t, codes.OutOfRange, st.Code())
			assert.Equal(t, gone.Error(), st.Message())
			require.Len(t, st.Details(), 1)
			info, ok := st.Details()[0].(*errdetails.ErrorInfo)
			require.True(t, ok)
			assert.Equal(t, "LOG_POSITION_GONE", info.GetReason())
			assert.Equal(t, map[string]string{"oldest_position": "first-place"}, info.GetMetadata())

			other := status.Convert(toStatus(fmt.Errorf("%w: %s", compute.ErrInvalidLogRequest, gone.Error())))
			assert.Equal(t, codes.InvalidArgument, other.Code())
			assert.Empty(t, other.Details())
		})
	}
}

func TestReadVMLogs_GivesThePage(t *testing.T) {
	at := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	orch := &vmLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator(), page: &compute.VMLogPage{
		Entries: []compute.LogEntry{
			{Timestamp: at, Level: "INFO", Message: "booted", Source: "serial"},
			{Level: "INFO", Message: "bad \xff byte", Source: "serial"},
		},
		NextCursor: "next",
		End:        true,
	}}
	svc := NewComputeGRPCService(logging.DefaultLogger(), orch)

	resp, err := svc.ReadVMLogs(t.Context(), &platformv1.ReadVMLogsRequest{
		Id: "vm-1", Since: timestamppb.New(at), Until: timestamppb.New(at.Add(time.Hour)), Lines: 7, Cursor: "here",
	})
	require.NoError(t, err)
	assert.Equal(t, compute.VMLogRequest{Since: at, Until: at.Add(time.Hour), Lines: 7, Cursor: "here"}, orch.got)
	assert.Equal(t, []string{"booted", "bad \uFFFD byte"}, logMessages(resp.GetEntries()))
	assert.Equal(t, at, resp.GetEntries()[0].GetTimestamp().AsTime())
	assert.Nil(t, resp.GetEntries()[1].GetTimestamp(), "a time that is not known is left out")
	assert.Equal(t, "next", resp.GetNextCursor())
	assert.True(t, resp.GetEnd())
	_, err = proto.Marshal(resp)
	assert.NoError(t, err, "a guest's bytes must not stop the page")
}

func TestReadContainerLogs_CursorReadsTheWhole(t *testing.T) {
	svc, backend := newContainerLogService(t)
	var want []string
	for i := range 700 {
		want = append(want, fmt.Sprintf("line %d", i))
	}
	backend.stdout = strings.Join(want[:400], "\n") + "\n"
	backend.stderr = strings.Join(want[400:], "\n") + "\n"

	var got []string
	req := &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 300}
	for range 3 {
		resp, err := svc.ReadContainerLogs(t.Context(), req)
		require.NoError(t, err)
		got = append(got, logMessages(resp.GetEntries())...)
		req.Cursor = resp.GetNextCursor()
		assert.Equal(t, len(got) == len(want), resp.GetEnd())
	}
	assert.Equal(t, want, got)

	// The container starts again: the place is gone, and the error names the
	// oldest one left.
	backend.started = backend.started.Add(time.Hour)
	first, err := svc.ReadContainerLogs(t.Context(), &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 1})
	require.NoError(t, err)
	_, err = svc.ReadContainerLogs(t.Context(), req)
	require.Equal(t, codes.OutOfRange, status.Code(err), "%v", err)
	oldest := status.Convert(err).Message()
	oldest = oldest[strings.LastIndex(oldest, " ")+1:]
	again, err := svc.ReadContainerLogs(t.Context(), &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 1, Cursor: oldest})
	require.NoError(t, err)
	assert.Equal(t, logMessages(first.GetEntries()), logMessages(again.GetEntries()))
}

func TestReadContainerLogs_OneEntryPerLine(t *testing.T) {
	svc, backend := newContainerLogService(t)
	backend.stdout, backend.stderr = "out 1\nout 2\n", "err 1\n"

	for _, tt := range []struct {
		name           string
		stdout, stderr bool
		want           []string
	}{
		{"both by default", false, false, []string{"out 1", "out 2", "err 1"}},
		{"stdout", true, false, []string{"out 1", "out 2"}},
		{"stderr", false, true, []string{"err 1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := svc.ReadContainerLogs(t.Context(), &platformv1.ReadContainerLogsRequest{Id: logContainerID, Stdout: tt.stdout, Stderr: tt.stderr})
			require.NoError(t, err)
			assert.Equal(t, tt.want, logMessages(resp.GetEntries()))
			for _, e := range resp.GetEntries() {
				assert.Equal(t, logContainerID, e.GetSource())
				assert.Nil(t, e.GetTimestamp())
			}
		})
	}
}

func TestReadContainerLogs_Errors(t *testing.T) {
	svc, _ := newContainerLogService(t)
	for _, tt := range []struct {
		name string
		svc  *ComputeGRPCService
		req  *platformv1.ReadContainerLogsRequest
		want codes.Code
	}{
		{"missing id", svc, &platformv1.ReadContainerLogsRequest{}, codes.InvalidArgument},
		{"unknown container", svc, &platformv1.ReadContainerLogsRequest{Id: "other"}, codes.NotFound},
		{"bad cursor", svc, &platformv1.ReadContainerLogsRequest{Id: logContainerID, Cursor: "?"}, codes.InvalidArgument},
		{"too many lines", svc, &platformv1.ReadContainerLogsRequest{Id: logContainerID, Lines: 5001}, codes.InvalidArgument},
		{"bad since", svc, &platformv1.ReadContainerLogsRequest{Id: logContainerID, Since: &timestamppb.Timestamp{Nanos: -1}}, codes.InvalidArgument},
		{"no orchestrator", createTestComputeServiceNoOrchestrator(t), &platformv1.ReadContainerLogsRequest{Id: logContainerID}, codes.FailedPrecondition},
		{"no container logs", NewComputeGRPCService(logging.DefaultLogger(), newGRPCMockOrchestrator()), &platformv1.ReadContainerLogsRequest{Id: logContainerID}, codes.Unimplemented},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := tt.svc.ReadContainerLogs(t.Context(), tt.req)
			assert.Nil(t, resp)
			assert.Equal(t, tt.want, status.Code(err), "%v", err)
		})
	}
}
