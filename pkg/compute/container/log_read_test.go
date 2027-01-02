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

package container

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
)

// logBackend is a backend whose container has written the given output. The
// output before a since is left out by its length, cut.
type logBackend struct {
	*MockPodmanBackend
	stdout, stderr string
	cut            int
}

func (b *logBackend) GetContainerLogs(_ context.Context, id string, _ bool, since *time.Time) (*PodmanContainerLogs, error) {
	if b.logsError != nil {
		return nil, b.logsError
	}
	stdout := b.stdout
	if since != nil {
		stdout = stdout[b.cut:]
	}
	return &PodmanContainerLogs{ContainerID: id, Stdout: []byte(stdout), Stderr: []byte(b.stderr)}, nil
}

func newLogOrchestrator(t *testing.T) (*Orchestrator, *logBackend, string) {
	t.Helper()
	backend := &logBackend{MockPodmanBackend: NewMockPodmanBackend()}
	orch, err := NewOrchestrator(OrchestratorConfig{Logger: testLogger()}, WithPodmanBackend(backend))
	require.NoError(t, err)
	t.Cleanup(func() { _ = orch.Close() })
	c, err := orch.Create(t.Context(), &OrchestratorContainerSpec{Name: "logs", Image: "alpine:latest"})
	require.NoError(t, err)
	require.NoError(t, orch.Start(t.Context(), c.ID))
	return orch, backend, c.ID
}

func bothStreams(cursor string, lines int) LogPageRequest {
	return LogPageRequest{
		VMLogRequest: compute.VMLogRequest{Cursor: cursor, Lines: lines},
		Stdout:       true,
		Stderr:       true,
	}
}

func readPage(t *testing.T, orch *Orchestrator, id string, req LogPageRequest) *compute.VMLogPage {
	t.Helper()
	page, err := orch.ReadLogs(t.Context(), id, req)
	require.NoError(t, err)
	require.NotEmpty(t, page.NextCursor)
	return page
}

func pageMessages(entries []compute.LogEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Message)
	}
	return out
}

func numberedLines(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s %d\n", prefix, i)
	}
	return b.String()
}

func TestReadLogs_CursorReadsTheWhole(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.stderr = numberedLines("out", 700), numberedLines("err", 600)

	var got []string
	req := bothStreams("", 0)
	for pages := 1; ; pages++ {
		page := readPage(t, orch, id, req)
		got = append(got, pageMessages(page.Entries)...)
		if page.End {
			assert.Equal(t, 3, pages)
			break
		}
		assert.Len(t, page.Entries, 500)
		req.Cursor = page.NextCursor
	}

	stream, err := orch.Logs(t.Context(), id, LogOptions{Stdout: true, Stderr: true})
	require.NoError(t, err)
	whole, err := io.ReadAll(stream)
	require.NoError(t, err)
	assert.Equal(t, string(whole), strings.Join(got, "\n")+"\n", "the pages and the stream give the same log")
}

func TestReadLogs_AllIsOnePage(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	long := strings.Repeat("x", compute.MaxLogPageBytes)
	backend.stdout, backend.stderr = numberedLines("out", 6000)+long+"\n", "err 1\nerr"

	req := bothStreams("", 1)
	req.All = true
	page := readPage(t, orch, id, req)
	assert.True(t, page.End)
	require.Len(t, page.Entries, 6002)
	assert.Equal(t, []string{"out 5999", long, "err 1"}, pageMessages(page.Entries[5999:]))

	// The cursor has the place after them in each output.
	backend.stdout += "out 6000\n"
	backend.stderr += " 2\n"
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Equal(t, []string{"out 6000", "err 2"}, pageMessages(page.Entries))
}

func TestReadLogs_LineBetweenPages(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.stderr = "out 1\nout 2\n", "err 1\nerr 2\n"

	page := readPage(t, orch, id, bothStreams("", 3))
	assert.Equal(t, []string{"out 1", "out 2", "err 1"}, pageMessages(page.Entries))
	assert.False(t, page.End)

	// Both outputs grow: neither moves the place in the other.
	backend.stdout += "out 3\n"
	backend.stderr += "err 3\n"
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Equal(t, []string{"out 3", "err 2", "err 3"}, pageMessages(page.Entries))
	assert.True(t, page.End)

	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Empty(t, page.Entries)
	assert.True(t, page.End)
}

func TestReadLogs_UnfinishedLineWaits(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.stderr = "one\ntw", "err\r\n"

	page := readPage(t, orch, id, bothStreams("", 0))
	assert.Equal(t, []string{"one", "err"}, pageMessages(page.Entries))
	assert.True(t, page.End)

	backend.stdout += "o\nthr"
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Equal(t, []string{"two"}, pageMessages(page.Entries))

	require.NoError(t, orch.Stop(t.Context(), id, time.Second))
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Equal(t, []string{"thr"}, pageMessages(page.Entries), "a stopped container ends its last line")

	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Empty(t, page.Entries)
	assert.True(t, page.End)
}

func TestReadLogs_PageBounds(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)

	for _, n := range []int{-1, 5001} {
		_, err := orch.ReadLogs(t.Context(), id, bothStreams("", n))
		assert.ErrorIs(t, err, compute.ErrInvalidLogRequest)
	}

	half := strings.Repeat("x", compute.MaxLogPageBytes/2)
	backend.stdout, backend.stderr = half+"\n"+half+"\n", "err\n"
	page := readPage(t, orch, id, bothStreams("", 0))
	assert.Len(t, page.Entries, 1, "a line that does not fit waits for the next page")
	assert.False(t, page.End)
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Len(t, page.Entries, 2)
	assert.True(t, page.End)

	backend.stdout = half + half + half + "\nafter\n"
	page = readPage(t, orch, id, bothStreams("", 0))
	assert.Equal(t, []string{half + half + half}, pageMessages(page.Entries), "a longer line is given alone")
	assert.False(t, page.End)
	page = readPage(t, orch, id, bothStreams(page.NextCursor, 0))
	assert.Equal(t, []string{"after", "err"}, pageMessages(page.Entries))
}

func TestReadLogs_CursorOfAnEarlierRun(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout = "one\ntwo\n"
	page := readPage(t, orch, id, bothStreams("", 1))

	assertGone := func(t *testing.T) {
		t.Helper()
		_, err := orch.ReadLogs(t.Context(), id, bothStreams(page.NextCursor, 0))
		require.ErrorIs(t, err, compute.ErrLogPositionGone)
		var gone *compute.LogPositionGoneError
		require.ErrorAs(t, err, &gone)
		oldest := readPage(t, orch, id, bothStreams(gone.Oldest, 1))
		assert.Equal(t, []string{"new"}, pageMessages(oldest.Entries))
	}
	t.Run("a log cut short", func(t *testing.T) {
		backend.stdout = "new"[:0]
		backend.stderr = "new\n"
		assertGone(t)
	})
	t.Run("a new start", func(t *testing.T) {
		backend.stdout, backend.stderr = "new\ntwo\n", ""
		require.NoError(t, orch.Stop(t.Context(), id, time.Second))
		require.NoError(t, orch.Start(t.Context(), id))
		assertGone(t)
	})
}

func TestReadLogs_BadRequestRefused(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.cut = "one\ntwo\nthree\n", len("one\n")
	first := readPage(t, orch, id, bothStreams("", 1))

	outOnly := LogPageRequest{VMLogRequest: compute.VMLogRequest{Cursor: first.NextCursor}, Stdout: true}
	inside := bothStreams(first.NextCursor, 0)
	otherSince := bothStreams(first.NextCursor, 0)
	otherSince.Since = time.Unix(1700000000, 0)
	until := bothStreams("", 0)
	until.Until = time.Now()
	for name, req := range map[string]LogPageRequest{
		"no output chosen":              {},
		"not a cursor":                  bothStreams("not a cursor", 0),
		"a cursor of another choice":    outOnly,
		"a cursor of another since":     otherSince,
		"an until, which has no answer": until,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := orch.ReadLogs(t.Context(), id, req)
			assert.ErrorIs(t, err, compute.ErrInvalidLogRequest)
		})
	}
	t.Run("a cursor inside a line", func(t *testing.T) {
		backend.stdout = "longer than before\n"
		_, err := orch.ReadLogs(t.Context(), id, inside)
		assert.ErrorIs(t, err, compute.ErrInvalidLogRequest)
	})
}

func TestReadLogs_Since(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)
	backend.stdout, backend.cut = "one\ntwo\nthree\n", len("one\n")
	req := bothStreams("", 1)
	req.Since = time.Unix(1700000000, 0)

	page := readPage(t, orch, id, req)
	assert.Equal(t, []string{"two"}, pageMessages(page.Entries))
	req.Cursor = page.NextCursor
	page = readPage(t, orch, id, req)
	assert.Equal(t, []string{"three"}, pageMessages(page.Entries))
	assert.True(t, page.End)
}

func TestReadLogs_Refusals(t *testing.T) {
	orch, backend, id := newLogOrchestrator(t)

	_, err := orch.ReadLogs(t.Context(), "", bothStreams("", 0))
	assert.ErrorIs(t, err, ErrInvalidContainerID)
	_, err = orch.ReadLogs(t.Context(), "nope", bothStreams("", 0))
	assert.ErrorIs(t, err, ErrContainerNotFound)

	backend.logsError = io.ErrUnexpectedEOF
	_, err = orch.ReadLogs(t.Context(), id, bothStreams("", 0))
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)

	require.NoError(t, orch.Close())
	_, err = orch.ReadLogs(t.Context(), id, bothStreams("", 0))
	assert.ErrorIs(t, err, ErrOrchestratorClosed)
}
