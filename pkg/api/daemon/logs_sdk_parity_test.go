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
	"context"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkcompute "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// keptVMLog is a VM's log that serves the stream and the pages from one list
// of entries. A position is the index of an entry; those before gone are no
// longer kept. A server calls it in its own goroutine, so mu guards what a
// test reads or changes while the server runs.
type keptVMLog struct {
	*grpcMockOrchestrator
	entries []compute.LogEntry

	mu   sync.Mutex
	gone int
	got  compute.VMLogRequest
}

// request returns the last request for a page.
func (o *keptVMLog) request() compute.VMLogRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.got
}

// drop forgets the entries before position.
func (o *keptVMLog) drop(position int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.gone = position
}

func (o *keptVMLog) StreamVMLogs(_ context.Context, _ string, _ compute.VMLogOptions, sink compute.VMLogSink) error {
	o.mu.Lock()
	gone := o.gone
	o.mu.Unlock()
	for _, entry := range o.entries[gone:] {
		if err := sink(entry); err != nil {
			return err
		}
	}
	return nil
}

func (o *keptVMLog) ReadVMLogs(_ context.Context, _ string, req compute.VMLogRequest) (*compute.VMLogPage, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got = req
	from := o.gone
	if req.Cursor != "" {
		position, err := strconv.Atoi(req.Cursor)
		if err != nil {
			return nil, err
		}
		if from = position; from < o.gone {
			return nil, &compute.LogPositionGoneError{Oldest: strconv.Itoa(o.gone)}
		}
	}
	lines := req.Lines
	if lines == 0 {
		lines = 500
	}
	to := min(from+lines, len(o.entries))
	return &compute.VMLogPage{Entries: o.entries[from:to], NextCursor: strconv.Itoa(to), End: to == len(o.entries)}, nil
}

// streamedContainerLog is containerLogOrchestrator with the engine's stream.
type streamedContainerLog struct {
	*containerLogOrchestrator
}

func (o streamedContainerLog) Logs(ctx context.Context, id string, opts container.LogOptions) (io.ReadCloser, error) {
	return o.engine.Logs(ctx, id, opts)
}

// sentLogs keeps what a log stream sends.
type sentLogs struct {
	grpc.ServerStream
	ctx     context.Context
	entries []*platformv1.LogEntry
}

func (s *sentLogs) Context() context.Context { return s.ctx }

func (s *sentLogs) Send(entry *platformv1.LogEntry) error {
	s.entries = append(s.entries, entry)
	return nil
}

// sdkEntry is what the SDK gives for a gRPC entry.
func sdkEntry(e *platformv1.LogEntry) sdkcompute.LogEntry {
	entry := sdkcompute.LogEntry{Stream: e.GetSource(), Level: e.GetLevel(), Message: e.GetMessage(), Metadata: e.GetMetadata()}
	if e.GetTimestamp() != nil {
		entry.Timestamp = e.GetTimestamp().AsTime()
	}
	return entry
}

func newVMLog() *keptVMLog {
	orch := &keptVMLog{grpcMockOrchestrator: newGRPCMockOrchestrator()}
	at := time.Date(2026, 8, 1, 0, 0, 0, 1, time.UTC)
	for i := range 1100 {
		orch.entries = append(orch.entries, compute.LogEntry{
			Timestamp: at.Add(time.Duration(i) * time.Millisecond), Level: "INFO", Message: fmt.Sprintf("line %d", i), Source: "serial",
		})
	}
	return orch
}

// dialLogs serves orch over tr and returns an SDK client connected to it.
func dialLogs(t *testing.T, tr vmSDKTransport, orch compute.Orchestrator) *sdkcompute.Client {
	t.Helper()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{ComputeOrchestrator: orch, Logger: slog.New(slog.DiscardHandler)})
	return tr.dial(t, provider, NewComputeGRPCService(logging.DefaultLogger(), orch))
}

// readPages reads from the oldest entry to the end and returns the entries
// and the number of pages.
func readPages(t *testing.T, read func(cursor string) (*sdkcompute.LogPage, error)) (entries []sdkcompute.LogEntry, pages int) {
	t.Helper()
	cursor := ""
	for pages < 10 {
		page, err := read(cursor)
		require.NoError(t, err)
		require.NotEmpty(t, page.NextCursor)
		entries = append(entries, page.Entries...)
		pages++
		if page.End {
			return entries, pages
		}
		cursor = page.NextCursor
	}
	require.Fail(t, "the log has no end")
	return nil, 0
}

func TestVMLogsSDKParity_CursorReadsTheWhole(t *testing.T) {
	orch := newVMLog()
	sent := &sentLogs{ctx: t.Context()}
	require.NoError(t, NewComputeGRPCService(logging.DefaultLogger(), orch).GetVMLogs(&platformv1.GetVMLogsRequest{Id: "vm-1"}, sent))
	require.Len(t, sent.entries, len(orch.entries))
	want := make([]sdkcompute.LogEntry, 0, len(sent.entries))
	for _, e := range sent.entries {
		want = append(want, sdkEntry(e))
	}
	since, until := orch.entries[0].Timestamp, orch.entries[len(orch.entries)-1].Timestamp

	for _, tr := range vmSDKTransports {
		t.Run(tr.name, func(t *testing.T) {
			client := dialLogs(t, tr, orch)
			for _, tt := range []struct {
				lines uint32
				pages int
			}{{0, 3}, {400, 3}, {1100, 1}} {
				got, pages := readPages(t, func(cursor string) (*sdkcompute.LogPage, error) {
					return client.ReadVMLogs(t.Context(), &sdkcompute.ReadVMLogsParams{ID: "vm-1", Lines: tt.lines, Cursor: cursor})
				})
				assert.Equal(t, want, got, "pages of %d", tt.lines)
				assert.Equal(t, tt.pages, pages, "pages of %d", tt.lines)
			}

			_, err := client.ReadVMLogs(t.Context(), &sdkcompute.ReadVMLogsParams{ID: "vm-1", Since: since, Until: until, Lines: 7, Cursor: "3"})
			require.NoError(t, err)
			assert.Equal(t, compute.VMLogRequest{Since: since, Until: until, Lines: 7, Cursor: "3"}, orch.request())
		})
	}
}

func TestVMLogsSDKParity_PositionGone(t *testing.T) {
	for _, tr := range vmSDKTransports {
		t.Run(tr.name, func(t *testing.T) {
			orch := newVMLog()
			client := dialLogs(t, tr, orch)
			page, err := client.ReadVMLogs(t.Context(), &sdkcompute.ReadVMLogsParams{ID: "vm-1", Lines: 10})
			require.NoError(t, err)

			orch.drop(1000)
			_, err = client.ReadVMLogs(t.Context(), &sdkcompute.ReadVMLogsParams{ID: "vm-1", Cursor: page.NextCursor})
			var gone *sdkcompute.ErrLogPositionGone
			require.ErrorAs(t, err, &gone)
			assert.Equal(t, "1000", gone.Oldest)

			page, err = client.ReadVMLogs(t.Context(), &sdkcompute.ReadVMLogsParams{ID: "vm-1", Cursor: gone.Oldest, Lines: 1})
			require.NoError(t, err)
			require.Len(t, page.Entries, 1)
			assert.Equal(t, "line 1000", page.Entries[0].Message)
		})
	}
}

func TestContainerLogsSDKParity_CursorReadsTheWhole(t *testing.T) {
	svc, backend := newContainerLogService(t)
	engine, ok := svc.orchestrator.(*containerLogOrchestrator)
	require.True(t, ok)
	orch := streamedContainerLog{engine}
	var stdout, stderr strings.Builder
	for i := range 700 {
		fmt.Fprintf(&stdout, "out %d\n", i)
		fmt.Fprintf(&stderr, "err %d\n", i)
	}
	backend.stdout, backend.stderr = stdout.String(), stderr.String()

	for _, tt := range []struct {
		name           string
		stdout, stderr bool
		pages          int
	}{
		{"both", false, false, 3},
		{"stdout", true, false, 2},
		{"stderr", false, true, 2},
	} {
		sent := &sentLogs{ctx: t.Context()}
		require.NoError(t, NewComputeGRPCService(logging.DefaultLogger(), orch).GetContainerLogs(
			&platformv1.GetContainerLogsRequest{Id: logContainerID, Stdout: tt.stdout, Stderr: tt.stderr}, sent))
		want := strings.Join(logMessages(sent.entries), "")
		require.NotEmpty(t, want)

		// The stream has a chunk in an entry and the page has a line, so the
		// other fields are compared with the entries of a gRPC page.
		page, err := svc.ReadContainerLogs(t.Context(), &platformv1.ReadContainerLogsRequest{
			Id: logContainerID, Lines: maxLogLines, Stdout: tt.stdout, Stderr: tt.stderr,
		})
		require.NoError(t, err)
		require.True(t, page.GetEnd())
		wantEntries := make([]sdkcompute.LogEntry, 0, len(page.GetEntries()))
		for _, e := range page.GetEntries() {
			wantEntries = append(wantEntries, sdkEntry(e))
		}

		for _, tr := range vmSDKTransports {
			t.Run(tt.name+" "+tr.name, func(t *testing.T) {
				client := dialLogs(t, tr, orch)
				entries, pages := readPages(t, func(cursor string) (*sdkcompute.LogPage, error) {
					return client.ReadContainerLogs(t.Context(), &sdkcompute.ReadContainerLogsParams{
						ID: logContainerID, Stdout: tt.stdout, Stderr: tt.stderr, Cursor: cursor,
					})
				})
				var got strings.Builder
				for _, entry := range entries {
					got.WriteString(entry.Message + "\n")
				}
				assert.Equal(t, want, got.String())
				assert.Equal(t, wantEntries, entries)
				assert.Equal(t, tt.pages, pages)
			})
		}
	}
}
