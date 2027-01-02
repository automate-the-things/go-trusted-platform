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

package daemon

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// maxStreamedLineBytes is the longest part of a container's line in one entry
// of a stream.
const maxStreamedLineBytes = 64 << 10

// containerLogReader is the orchestrator capability required for reading a
// container's log in pages.
type containerLogReader interface {
	ReadLogs(ctx context.Context, id string, req container.LogPageRequest) (*compute.VMLogPage, error)
}

func (s *ComputeGRPCService) vmLogStreamer() (compute.VMLogStreamer, error) {
	if s.orchestrator == nil {
		return nil, status.Error(codes.FailedPrecondition, "compute orchestrator not initialized")
	}
	r, ok := s.orchestrator.(compute.VMLogStreamer)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "VM logs not supported by this compute orchestrator")
	}
	return r, nil
}

func (s *ComputeGRPCService) vmLogReader() (compute.VMLogReader, error) {
	if s.orchestrator == nil {
		return nil, status.Error(codes.FailedPrecondition, "compute orchestrator not initialized")
	}
	r, ok := s.orchestrator.(compute.VMLogReader)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "VM logs not supported by this compute orchestrator")
	}
	return r, nil
}

// GetVMLogs streams VM logs (server streaming).
func (s *ComputeGRPCService) GetVMLogs(req *platformv1.GetVMLogsRequest, stream grpc.ServerStreamingServer[platformv1.LogEntry]) error {
	streamer, err := s.vmLogStreamer()
	if err != nil {
		return err
	}
	vmID := req.GetId()
	if vmID == "" {
		return status.Error(codes.InvalidArgument, "VM ID is required")
	}
	opts := compute.VMLogOptions{Follow: req.GetFollow(), TailLines: int(req.GetTailLines())}
	if req.GetSince() != nil {
		opts.Since = req.GetSince().AsTime()
	}
	err = streamer.StreamVMLogs(stream.Context(), vmID, opts, func(e compute.LogEntry) error {
		return stream.Send(&platformv1.LogEntry{
			Timestamp: timestamppb.New(e.Timestamp),
			Level:     e.Level,
			Message:   e.Message,
			Source:    e.Source,
		})
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return vmOpsErrToStatus(err)
	}
	return nil
}

// ReadVMLogs gives one page of a VM's serial log and the cursor after it.
func (s *ComputeGRPCService) ReadVMLogs(ctx context.Context, req *platformv1.ReadVMLogsRequest) (*platformv1.ReadLogsResponse, error) {
	reader, err := s.vmLogReader()
	if err != nil {
		return nil, err
	}
	vmID := req.GetId()
	if vmID == "" {
		return nil, status.Error(codes.InvalidArgument, "VM ID is required")
	}
	page, err := logPageRequest(req)
	if err != nil {
		return nil, err
	}
	resp, err := reader.ReadVMLogs(ctx, vmID, page)
	if err != nil {
		s.logger.Error(err, "Failed to read VM logs", "vm_id", vmID)
		return nil, vmOpsErrToStatus(err)
	}
	return logPageToProto(resp), nil
}

// GetContainerLogs streams container logs (server streaming). It delegates
// to the orchestrator's Logs verb and streams the log data as LogEntry
// messages.
func (s *ComputeGRPCService) GetContainerLogs(req *platformv1.GetContainerLogsRequest, stream grpc.ServerStreamingServer[platformv1.LogEntry]) error {
	if s.orchestrator == nil {
		return status.Error(codes.FailedPrecondition, "compute orchestrator not initialized")
	}

	containerID := req.GetId()
	if containerID == "" {
		return status.Error(codes.InvalidArgument, "container ID is required")
	}

	streamer, ok := s.orchestrator.(containerLogStreamer)
	if !ok {
		return status.Error(codes.Unimplemented, "container logs not supported by this orchestrator")
	}

	opts := container.LogOptions{
		Follow:     req.GetFollow(),
		Timestamps: req.GetTimestamps(),
	}
	opts.Stdout, opts.Stderr = logOutputs(req)
	if req.GetTailLines() > 0 {
		opts.Tail = strconv.FormatUint(uint64(req.GetTailLines()), 10)
	}
	if req.GetSince() != nil {
		opts.Since = req.GetSince().AsTime()
	}
	if req.GetUntil() != nil {
		opts.Until = req.GetUntil().AsTime()
	}

	reader, err := streamer.Logs(stream.Context(), containerID, opts)
	if err != nil {
		s.logger.Error(err, "Failed to open container logs", "container_id", containerID)
		return containerLogsErrToStatus(err)
	}
	defer reader.Close()

	// Each entry is one line, as in a page; a line that is longer than the
	// buffer is more than one. Bytes that are not UTF-8 would end the stream.
	lines := bufio.NewReaderSize(reader, maxStreamedLineBytes)
	for {
		line, _, readErr := lines.ReadLine()
		if err := stream.Context().Err(); err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return containerLogsErrToStatus(readErr)
		}
		entry := &platformv1.LogEntry{
			Timestamp: timestamppb.Now(),
			Level:     "INFO",
			Message:   strings.ToValidUTF8(string(line), "\uFFFD"),
			Source:    containerID,
		}
		if sendErr := stream.Send(entry); sendErr != nil {
			return status.Error(codes.Internal, "failed to send log entry: "+sendErr.Error())
		}
	}
}

// ReadContainerLogs gives one page of a container's log, one entry per line,
// and the cursor after it.
func (s *ComputeGRPCService) ReadContainerLogs(ctx context.Context, req *platformv1.ReadContainerLogsRequest) (*platformv1.ReadLogsResponse, error) {
	if s.orchestrator == nil {
		return nil, status.Error(codes.FailedPrecondition, "compute orchestrator not initialized")
	}
	containerID := req.GetId()
	if containerID == "" {
		return nil, status.Error(codes.InvalidArgument, "container ID is required")
	}
	reader, ok := s.orchestrator.(containerLogReader)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "container logs not supported by this orchestrator")
	}
	page, err := logPageRequest(req)
	if err != nil {
		return nil, err
	}
	opts := container.LogPageRequest{VMLogRequest: page}
	opts.Stdout, opts.Stderr = logOutputs(req)
	resp, err := reader.ReadLogs(ctx, containerID, opts)
	if err != nil {
		s.logger.Error(err, "Failed to read container logs", "container_id", containerID)
		return nil, containerLogsErrToStatus(err)
	}
	return logPageToProto(resp), nil
}

// logOutputs gives the outputs a request asks for: both when it names none.
func logOutputs(req interface {
	GetStdout() bool
	GetStderr() bool
}) (stdout, stderr bool) {
	if !req.GetStdout() && !req.GetStderr() {
		return true, true
	}
	return req.GetStdout(), req.GetStderr()
}

// logPageRequest converts the fields the two page requests share. A time that
// is not a valid Timestamp is InvalidArgument.
func logPageRequest(req interface {
	GetSince() *timestamppb.Timestamp
	GetUntil() *timestamppb.Timestamp
	GetLines() uint32
	GetCursor() string
}) (compute.VMLogRequest, error) {
	since, err := logTime("since", req.GetSince())
	if err != nil {
		return compute.VMLogRequest{}, err
	}
	until, err := logTime("until", req.GetUntil())
	if err != nil {
		return compute.VMLogRequest{}, err
	}
	return compute.VMLogRequest{Since: since, Until: until, Lines: int(req.GetLines()), Cursor: req.GetCursor()}, nil
}

// logTime converts one time of a page request; an absent one is the zero time.
func logTime(name string, ts *timestamppb.Timestamp) (time.Time, error) {
	if ts == nil {
		return time.Time{}, nil
	}
	if err := ts.CheckValid(); err != nil {
		return time.Time{}, status.Error(codes.InvalidArgument, name+": "+err.Error())
	}
	return ts.AsTime(), nil
}

// logPageToProto converts a page. An entry whose time is not known has no
// timestamp. Bytes that are not UTF-8 are replaced: protobuf refuses a string
// that holds them, and a refused page would stop the cursor there for good.
func logPageToProto(page *compute.VMLogPage) *platformv1.ReadLogsResponse {
	resp := &platformv1.ReadLogsResponse{
		Entries:    make([]*platformv1.LogEntry, 0, len(page.Entries)),
		NextCursor: page.NextCursor,
		End:        page.End,
	}
	for _, e := range page.Entries {
		entry := &platformv1.LogEntry{
			Level:   e.Level,
			Message: strings.ToValidUTF8(e.Message, "\uFFFD"),
			Source:  e.Source,
		}
		if !e.Timestamp.IsZero() {
			entry.Timestamp = timestamppb.New(e.Timestamp)
		}
		resp.Entries = append(resp.Entries, entry)
	}
	return resp
}

// containerLogsErrToStatus maps container log errors onto gRPC status codes.
func containerLogsErrToStatus(err error) error {
	switch {
	case errors.Is(err, container.ErrContainerNotFound),
		errors.Is(err, compute.ErrInstanceNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, container.ErrInvalidContainerID),
		errors.Is(err, compute.ErrInvalidInstanceID),
		errors.Is(err, compute.ErrInvalidLogRequest):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, compute.ErrLogPositionGone):
		return logPositionGoneStatus(err)
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

// logPositionGoneStatus is the status of a log read whose position is gone.
// The oldest position left, when err gives it, is in an ErrorInfo detail, so a
// client need not read it out of the message.
func logPositionGoneStatus(err error) error {
	st := status.New(codes.OutOfRange, err.Error())
	var gone *compute.LogPositionGoneError
	if !errors.As(err, &gone) {
		return st.Err()
	}
	detailed, detailErr := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   response.ReasonLogPositionGone,
		Domain:   response.ErrorInfoDomain,
		Metadata: map[string]string{response.MetadataOldestPosition: gone.Oldest},
	})
	if detailErr != nil {
		return st.Err()
	}
	return detailed.Err()
}
