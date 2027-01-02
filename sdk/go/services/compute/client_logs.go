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
	"io"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// GetContainerLogsParams contains parameters for getting container logs.
type GetContainerLogsParams struct {
	// ID is the container identifier.
	ID string
	// Follow enables streaming of new log entries.
	Follow bool
	// TailLines limits output to the last N lines (0 = all).
	TailLines uint32
	// Stdout includes stdout log stream.
	Stdout bool
	// Stderr includes stderr log stream.
	Stderr bool
	// Since returns log entries at or after this time (zero value = no lower bound).
	Since time.Time
	// Until returns log entries at or before this time (zero value = no upper bound).
	Until time.Time
	// Timestamps prefixes each log line with its timestamp.
	Timestamps bool
}

// ReadVMLogsParams names one page of a virtual machine's log.
type ReadVMLogsParams struct {
	// ID is the virtual machine identifier.
	ID string
	// Since leaves out entries before this time (zero value = no lower bound).
	Since time.Time
	// Until leaves out entries after this time (zero value = no upper bound).
	Until time.Time
	// Lines is the most entries in the page, up to 5000 (0 = 500).
	Lines uint32
	// Cursor is NextCursor of the page before; empty starts at the oldest entry.
	Cursor string
}

// ReadContainerLogsParams names one page of a container's log.
type ReadContainerLogsParams struct {
	// ID is the container identifier.
	ID string
	// Stdout and Stderr choose the outputs; neither means both.
	Stdout bool
	Stderr bool
	// Since leaves out entries before this time (zero value = no lower bound).
	Since time.Time
	// Until leaves out entries after this time (zero value = no upper bound).
	Until time.Time
	// Lines is the most entries in the page, up to 5000 (0 = 500).
	Lines uint32
	// Cursor is NextCursor of the page before; empty starts at the oldest entry.
	Cursor string
}

// LogPage is one page of a workload's log, oldest entry first.
type LogPage struct {
	Entries []LogEntry `json:"entries" yaml:"entries"`
	// NextCursor continues after this page. It is set at the end too, where a
	// later read with it gives the entries written since.
	NextCursor string `json:"next_cursor" yaml:"next_cursor"`
	// End reports that the log held no further entry when the page was read.
	End bool `json:"end" yaml:"end"`
}

// ReadVMLogs reads one page of a virtual machine's log. Unlike a stream it
// works over every transport. The cause of the error is *ErrLogPositionGone
// when the cursor names a part of the log that is no longer kept.
func (c *Client) ReadVMLogs(ctx context.Context, params *ReadVMLogsParams) (*LogPage, error) {
	if params == nil || params.ID == "" {
		return nil, &ErrReadVMLogsFailed{Cause: ErrVMIDRequired}
	}
	reply, err := c.grpc.ReadVMLogs(ctx, &platformv1.ReadVMLogsRequest{
		Id:     params.ID,
		Since:  logTimeBound(params.Since),
		Until:  logTimeBound(params.Until),
		Lines:  params.Lines,
		Cursor: params.Cursor,
	})
	if err != nil {
		return nil, &ErrReadVMLogsFailed{ID: params.ID, Cause: logPositionGone(err)}
	}
	return logPageFromProto(reply), nil
}

// ReadContainerLogs reads one page of a container's log. Unlike a stream it
// works over every transport. The cause of the error is *ErrLogPositionGone
// when the cursor names a part of the log that is no longer kept.
func (c *Client) ReadContainerLogs(ctx context.Context, params *ReadContainerLogsParams) (*LogPage, error) {
	if params == nil || params.ID == "" {
		return nil, &ErrReadContainerLogsFailed{Cause: ErrContainerIDRequired}
	}
	reply, err := c.grpc.ReadContainerLogs(ctx, &platformv1.ReadContainerLogsRequest{
		Id:     params.ID,
		Stdout: params.Stdout,
		Stderr: params.Stderr,
		Since:  logTimeBound(params.Since),
		Until:  logTimeBound(params.Until),
		Lines:  params.Lines,
		Cursor: params.Cursor,
	})
	if err != nil {
		return nil, &ErrReadContainerLogsFailed{ID: params.ID, Cause: logPositionGone(err)}
	}
	return logPageFromProto(reply), nil
}

// logTimeBound leaves a zero time out of the request.
func logTimeBound(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func logPageFromProto(reply *platformv1.ReadLogsResponse) *LogPage {
	page := &LogPage{
		Entries:    make([]LogEntry, 0, len(reply.GetEntries())),
		NextCursor: reply.GetNextCursor(),
		End:        reply.GetEnd(),
	}
	for _, entry := range reply.GetEntries() {
		if entry != nil {
			page.Entries = append(page.Entries, *logEntryFromProto(entry))
		}
	}
	return page
}

// LogStreamCallback is called for each log entry received from the stream.
// Return a non-nil error to stop the stream.
type LogStreamCallback func(entry *LogEntry) error

// GetContainerLogsDomain streams container logs, invoking the callback for each entry.
// The callback receives domain LogEntry types. Streaming ends when the server
// closes the stream (io.EOF) or when the callback returns an error.
func (c *Client) GetContainerLogsDomain(ctx context.Context, params *GetContainerLogsParams, cb LogStreamCallback) error {
	if params == nil || params.ID == "" {
		return &ErrGetContainerLogsFailed{ID: "", Cause: ErrContainerIDRequired}
	}

	req := &platformv1.GetContainerLogsRequest{
		Id:         params.ID,
		Follow:     params.Follow,
		TailLines:  params.TailLines,
		Stdout:     params.Stdout,
		Stderr:     params.Stderr,
		Timestamps: params.Timestamps,
	}
	if !params.Since.IsZero() {
		req.Since = timestamppb.New(params.Since)
	}
	if !params.Until.IsZero() {
		req.Until = timestamppb.New(params.Until)
	}

	stream, err := c.grpc.GetContainerLogs(ctx, req)
	if err != nil {
		return &ErrGetContainerLogsFailed{ID: params.ID, Cause: err}
	}

	for {
		entry, recvErr := stream.Recv()
		if recvErr == io.EOF {
			return nil
		}
		if recvErr != nil {
			return &ErrGetContainerLogsFailed{ID: params.ID, Cause: recvErr}
		}

		domainEntry := logEntryFromProto(entry)
		if cbErr := cb(domainEntry); cbErr != nil {
			return cbErr
		}
	}
}

// GetContainerLogsBatch retrieves all container logs and returns them as a slice.
func (c *Client) GetContainerLogsBatch(ctx context.Context, params *GetContainerLogsParams) ([]*LogEntry, error) {
	var entries []*LogEntry
	err := c.GetContainerLogsDomain(ctx, params, func(entry *LogEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}
