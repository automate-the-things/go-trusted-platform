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
	"errors"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/container"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func logTools(t *testing.T, orch compute.Orchestrator) *mcp.ToolRegistry {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{ComputeOrchestrator: orch, Logger: logger}), logging.NewFromSlog(logger))
}

func toolMessages(t *testing.T, result interface{}) []string {
	t.Helper()
	entries, ok := result.(map[string]interface{})["entries"].([]interface{})
	require.True(t, ok, "%v", result)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.(map[string]interface{})["message"].(string))
	}
	return out
}

// pagedVMLog is a VM log of five entries in pages of req.Lines, at most two.
type pagedVMLog struct {
	*grpcMockOrchestrator
	got []compute.VMLogRequest
}

func (o *pagedVMLog) ReadVMLogs(_ context.Context, _ string, req compute.VMLogRequest) (*compute.VMLogPage, error) {
	o.got = append(o.got, req)
	from := 0
	if req.Cursor != "" {
		n, err := strconv.Atoi(req.Cursor)
		if err != nil {
			return nil, err
		}
		from = n
	}
	to := min(from+2, 5)
	page := &compute.VMLogPage{NextCursor: strconv.Itoa(to), End: to == 5}
	for i := from; i < to; i++ {
		page.Entries = append(page.Entries, compute.LogEntry{Message: "line " + strconv.Itoa(i), Source: "serial"})
	}
	return page, nil
}

func TestMCPVMLogs_PageAndTail(t *testing.T) {
	orch := &pagedVMLog{grpcMockOrchestrator: newGRPCMockOrchestrator()}
	tools := logTools(t, orch)

	result, err := tools.ExecuteTool(t.Context(), "vm_logs", map[string]interface{}{
		"vm_id": "vm-1", "since": "2026-08-01T00:00:00Z", "until": "2026-08-02T00:00:00Z", "lines": float64(2), "cursor": "2",
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"line 2", "line 3"}, toolMessages(t, result))
	assert.Equal(t, "4", result.(map[string]interface{})["next_cursor"])
	assert.Equal(t, false, result.(map[string]interface{})["end"])
	require.Len(t, orch.got, 1)
	assert.Equal(t, 2, orch.got[0].Lines)
	assert.Equal(t, "2026-08-01T00:00:00Z", orch.got[0].Since.Format("2006-01-02T15:04:05Z07:00"))
	assert.Equal(t, "2026-08-02T00:00:00Z", orch.got[0].Until.Format("2006-01-02T15:04:05Z07:00"))

	for _, tt := range []struct {
		name string
		args map[string]interface{}
		want []string
	}{
		{"tail", map[string]interface{}{"vm_id": "vm-1", "tail_lines": float64(3)}, []string{"line 2", "line 3", "line 4"}},
		{"tail zero is all", map[string]interface{}{"vm_id": "vm-1", "tail_lines": float64(0)}, []string{"line 0", "line 1", "line 2", "line 3", "line 4"}},
		{"no arguments", map[string]interface{}{"vm_id": "vm-1"}, []string{"line 0", "line 1", "line 2", "line 3", "line 4"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tools.ExecuteTool(t.Context(), "vm_logs", tt.args)
			require.NoError(t, err)
			assert.Equal(t, tt.want, toolMessages(t, result))
			got := result.(map[string]interface{})
			assert.Equal(t, "5", got["next_cursor"])
			assert.Equal(t, true, got["end"])
			assert.Equal(t, "vm-1", got["vm_id"])
			assert.InDelta(t, len(tt.want), got["count"], 0)
		})
	}
}

func numberedLogLines(from, to int) []string {
	out := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, "line "+strconv.Itoa(i))
	}
	return out
}

func TestMCPVMLogs_DefaultTail(t *testing.T) {
	const entries = 101
	orch := &keptVMLog{grpcMockOrchestrator: newGRPCMockOrchestrator()}
	for _, line := range numberedLogLines(0, entries) {
		orch.entries = append(orch.entries, compute.LogEntry{Message: line, Source: "serial"})
	}
	tools := logTools(t, orch)

	result, err := tools.ExecuteTool(t.Context(), "vm_logs", map[string]interface{}{"vm_id": "vm-1"})
	require.NoError(t, err)
	assert.Equal(t, numberedLogLines(1, entries), toolMessages(t, result), "no arguments give the newest 100")

	result, err = tools.ExecuteTool(t.Context(), "vm_logs", map[string]interface{}{"vm_id": "vm-1", "tail_lines": float64(0)})
	require.NoError(t, err)
	assert.Equal(t, numberedLogLines(0, entries), toolMessages(t, result), "tail_lines 0 gives every entry")
}

// errLogReadAgain ends a tail that follows a log that grows.
var errLogReadAgain = errors.New("the log is read again and again")

// growingVMLog is a VM's log that has gained a full page at every read after
// the first. Its lines arrive at the time they are first seen, as in the
// serial log.
type growingVMLog struct {
	*grpcMockOrchestrator
	arrived []time.Time
	grows   int
	reads   int
}

func (o *growingVMLog) ReadVMLogs(_ context.Context, _ string, req compute.VMLogRequest) (*compute.VMLogPage, error) {
	if o.reads++; o.reads > 10 {
		return nil, errLogReadAgain
	}
	if o.reads > 1 {
		// Clearly after the time the call takes for its end.
		at := time.Now().Add(time.Hour)
		for range o.grows {
			o.arrived = append(o.arrived, at)
		}
	}
	from := 0
	if req.Cursor != "" {
		n, err := strconv.Atoi(req.Cursor)
		if err != nil {
			return nil, err
		}
		from = n
	}
	limit := len(o.arrived)
	if !req.Until.IsZero() {
		limit = sort.Search(limit, func(i int) bool { return o.arrived[i].After(req.Until) })
	}
	to := max(from, min(from+req.Lines, limit))
	page := &compute.VMLogPage{NextCursor: strconv.Itoa(to), End: to >= limit}
	for i := from; i < to; i++ {
		page.Entries = append(page.Entries, compute.LogEntry{Timestamp: o.arrived[i], Message: "line " + strconv.Itoa(i), Source: "serial"})
	}
	return page, nil
}

func TestMCPVMLogs_TailOfAGrowingLogEnds(t *testing.T) {
	const standing = 2*maxLogLines + 10
	for _, tt := range []struct {
		name  string
		grows int
		tail  int
		end   bool
	}{
		{"a page at every read", maxLogLines, 3, false},
		{"a page at every read, whole", maxLogLines, 0, false},
		{"one entry at every read", 1, 3, false},
		{"no growth", 0, 3, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			orch := &growingVMLog{grpcMockOrchestrator: newGRPCMockOrchestrator(), grows: tt.grows}
			for range standing {
				orch.arrived = append(orch.arrived, time.Now())
			}
			tools := logTools(t, orch)
			result, err := tools.ExecuteTool(t.Context(), "vm_logs", map[string]interface{}{"vm_id": "vm-1", "tail_lines": float64(tt.tail)})
			require.NoError(t, err)
			from := 0
			if tt.tail > 0 {
				from = standing - tt.tail
			}
			assert.Equal(t, numberedLogLines(from, standing), toolMessages(t, result))
			got := result.(map[string]interface{})
			assert.Equal(t, tt.end, got["end"])

			// A later read from the cursor misses no entry.
			assert.Equal(t, strconv.Itoa(standing), got["next_cursor"])
		})
	}
}

// growingPodman gains a full page of stdout and a line of stderr after every
// read of its output.
type growingPodman struct {
	*logPodman
	reads int
}

func (p *growingPodman) GetContainerLogs(ctx context.Context, id string, follow bool, since *time.Time) (*container.PodmanContainerLogs, error) {
	if p.reads++; p.reads > 10 {
		return nil, errLogReadAgain
	}
	logs, err := p.logPodman.GetContainerLogs(ctx, id, follow, since)
	p.stdout += strings.Repeat("later out\n", maxLogLines)
	p.stderr += "later err\n"
	return logs, err
}

func TestMCPContainerLogs_TailOfAGrowingLogEnds(t *testing.T) {
	backend := &growingPodman{logPodman: &logPodman{started: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)}}
	tools := logTools(t, newContainerLogOrchestrator(t, backend))
	backend.stdout = strings.Join(numberedLogLines(0, maxLogLines+10), "\n") + "\n"
	backend.stderr = "bad\n"

	result, err := tools.ExecuteTool(t.Context(), "container_logs", map[string]interface{}{"id": logContainerID, "tail": "2"})
	require.NoError(t, err)
	assert.Equal(t, []string{"line " + strconv.Itoa(maxLogLines+9), "bad"}, toolMessages(t, result))
	page := result.(map[string]interface{})
	assert.Equal(t, true, page["end"])

	// A later read from the cursor misses no entry of either output.
	result, err = tools.ExecuteTool(t.Context(), "container_logs", map[string]interface{}{"id": logContainerID, "lines": float64(maxLogLines), "cursor": page["next_cursor"]})
	require.NoError(t, err)
	later := toolMessages(t, result)
	require.Len(t, later, maxLogLines)
	assert.Equal(t, "later out", later[0])
	result, err = tools.ExecuteTool(t.Context(), "container_logs", map[string]interface{}{"id": logContainerID, "cursor": result.(map[string]interface{})["next_cursor"], "lines": float64(maxLogLines)})
	require.NoError(t, err)
	assert.NotContains(t, toolMessages(t, result), "bad", "the entries before the cursor are not given again")
}

func TestMCPLogs_Refused(t *testing.T) {
	gone := &vmLogOrchestrator{grpcMockOrchestrator: newGRPCMockOrchestrator(), err: &compute.LogPositionGoneError{Oldest: "oldest-1"}}
	for _, args := range []map[string]interface{}{{"vm_id": "vm-1", "cursor": "old"}, {"vm_id": "vm-1", "tail_lines": float64(1)}} {
		_, err := logTools(t, gone).ExecuteTool(t.Context(), "vm_logs", args)
		assert.Equal(t, codes.OutOfRange, status.Code(err))
		assert.ErrorContains(t, err, "the oldest position left is oldest-1")
	}

	svc, _ := newContainerLogService(t)
	for _, tt := range []struct {
		tool string
		args map[string]interface{}
		want string
	}{
		{"vm_logs", map[string]interface{}{"vm_id": "vm-1", "tail_lines": float64(1), "cursor": "2"}, "tail_lines cannot be used with"},
		{"vm_logs", map[string]interface{}{"vm_id": "vm-1", "since": "yesterday"}, "ReadVMLogsRequest"},
		{"container_logs", map[string]interface{}{"id": logContainerID, "tail": "5", "lines": float64(2)}, "tail cannot be used with"},
		{"container_logs", map[string]interface{}{"id": logContainerID, "lines": float64(-1)}, "ReadContainerLogsRequest"},
		{"container_logs", map[string]interface{}{"id": logContainerID, "tail": "few"}, "tail is a number of lines or all"},
	} {
		_, err := logTools(t, svc.orchestrator).ExecuteTool(t.Context(), tt.tool, tt.args)
		assert.ErrorContains(t, err, tt.want)
	}
}

func TestMCPContainerLogs_CursorReadsTheWhole(t *testing.T) {
	svc, backend := newContainerLogService(t)
	backend.stdout, backend.stderr = "one\ntwo\nthree\n", "bad\n"
	tools := logTools(t, svc.orchestrator)

	var got []string
	cursor := ""
	for range 10 {
		result, err := tools.ExecuteTool(t.Context(), "container_logs", map[string]interface{}{
			"id": logContainerID, "lines": float64(2), "cursor": cursor, "stderr": false,
		})
		require.NoError(t, err)
		got = append(got, toolMessages(t, result)...)
		page := result.(map[string]interface{})
		cursor = page["next_cursor"].(string)
		if page["end"] == true {
			break
		}
	}
	assert.Equal(t, []string{"one", "two", "three"}, got)

	result, err := tools.ExecuteTool(t.Context(), "container_logs", map[string]interface{}{"id": logContainerID, "tail": "2", "stderr": false})
	require.NoError(t, err)
	assert.Equal(t, []string{"two", "three"}, toolMessages(t, result))
	assert.Equal(t, strings.Join([]string{"two", "three", ""}, "\n"), result.(map[string]interface{})["logs"])
}
