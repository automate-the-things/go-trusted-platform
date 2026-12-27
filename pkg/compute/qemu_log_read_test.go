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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLogVM inserts the machine vm1 whose work directory holds transcript.
func newLogVM(t *testing.T, running bool, transcript string) (*QEMUOrchestrator, *qemuInstance, string) {
	t.Helper()
	orch := newOpsOrchestrator(t)
	wd := t.TempDir()
	path := writeSerial(t, wd, transcript)
	return orch, insertVMInstance(t, orch, "vm1", running, &InstanceConfig{WorkDir: wd}), path
}

func appendSerial(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = f.WriteString(text)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func readPage(t *testing.T, orch *QEMUOrchestrator, req VMLogRequest) *VMLogPage {
	t.Helper()
	page, err := orch.ReadVMLogs(context.Background(), "vm1", req)
	require.NoError(t, err)
	return page
}

// readPages reads from req's cursor until a page reports the end.
func readPages(t *testing.T, orch *QEMUOrchestrator, req VMLogRequest) ([]LogEntry, []int) {
	t.Helper()
	var entries []LogEntry
	var sizes []int
	for {
		page := readPage(t, orch, req)
		entries = append(entries, page.Entries...)
		sizes = append(sizes, len(page.Entries))
		if page.End {
			return entries, sizes
		}
		require.NotEqual(t, req.Cursor, page.NextCursor, "a page that is not the last must move the cursor")
		req.Cursor = page.NextCursor
	}
}

func streamLogs(t *testing.T, orch *QEMUOrchestrator, opts VMLogOptions) []LogEntry {
	t.Helper()
	var entries []LogEntry
	require.NoError(t, orch.StreamVMLogs(context.Background(), "vm1", opts, func(e LogEntry) error {
		entries = append(entries, e)
		return nil
	}))
	return entries
}

func messages(entries []LogEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Message)
	}
	return out
}

func numberedLines(n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i)
	}
	return lines
}

func TestReadVMLogs_CursorReadsTheWhole(t *testing.T) {
	want := numberedLines(1234)
	orch, _, _ := newLogVM(t, true, strings.Join(want, "\n")+"\n")

	got, sizes := readPages(t, orch, VMLogRequest{})

	assert.Equal(t, want, messages(got))
	assert.Equal(t, []int{500, 500, 234}, sizes)
	assert.Equal(t, streamLogs(t, orch, VMLogOptions{}), got, "the pages and the stream give the same entries")
	for _, e := range got {
		require.Equal(t, "serial", e.Source)
		require.Equal(t, "INFO", e.Level)
		require.False(t, e.Timestamp.IsZero())
	}
}

func TestReadVMLogs_LineBetweenPages(t *testing.T) {
	orch, _, path := newLogVM(t, true, "one\ntwo\nthree\n")

	first := readPage(t, orch, VMLogRequest{Lines: 2})
	require.Equal(t, []string{"one", "two"}, messages(first.Entries))
	assert.False(t, first.End)

	appendSerial(t, path, "four\n")
	second := readPage(t, orch, VMLogRequest{Lines: 2, Cursor: first.NextCursor})
	assert.Equal(t, []string{"three", "four"}, messages(second.Entries))
	assert.True(t, second.End)

	appendSerial(t, path, "five\n")
	third := readPage(t, orch, VMLogRequest{Cursor: second.NextCursor})
	assert.Equal(t, []string{"five"}, messages(third.Entries))
	assert.True(t, third.End)
}

func TestReadVMLogs_UnfinishedLineWaits(t *testing.T) {
	orch, inst, path := newLogVM(t, true, "one\npar")

	first := readPage(t, orch, VMLogRequest{})
	assert.Equal(t, []string{"one"}, messages(first.Entries))
	assert.True(t, first.End)
	assert.Equal(t, []string{"one"}, messages(streamLogs(t, orch, VMLogOptions{})))

	again := readPage(t, orch, VMLogRequest{Cursor: first.NextCursor})
	assert.Empty(t, again.Entries)
	assert.Equal(t, first.NextCursor, again.NextCursor)

	appendSerial(t, path, "tial\nlast wor")
	second := readPage(t, orch, VMLogRequest{Cursor: again.NextCursor})
	assert.Equal(t, []string{"partial"}, messages(second.Entries))

	// The machine stops in the middle of a line: no end will arrive.
	appendSerial(t, path, "ds")
	orch.recordExit("vm1", inst)
	third := readPage(t, orch, VMLogRequest{Cursor: second.NextCursor})
	assert.Equal(t, []string{"last words"}, messages(third.Entries))
	assert.True(t, third.End)

	fourth := readPage(t, orch, VMLogRequest{Cursor: third.NextCursor})
	assert.Empty(t, fourth.Entries)
	assert.True(t, fourth.End)
}

func TestReadVMLogs_SinceAndUntil(t *testing.T) {
	orch, inst, path := newLogVM(t, true, "")
	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, inst.logs.begin(path, func(err error) { t.Error(err) }))
		start := time.Now()
		// The lines arrive ten seconds apart, the third in two parts.
		for _, text := range []string{"one\n", "two\nthr", "ee\nfour\n", "five\n"} {
			appendSerial(t, path, text)
			time.Sleep(10 * time.Second)
		}
		at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }

		cases := []struct {
			name string
			req  VMLogRequest
			want []string
		}{
			{"no bound", VMLogRequest{}, []string{"one", "two", "three", "four", "five"}},
			{"since", VMLogRequest{Since: at(15)}, []string{"three", "four", "five"}},
			{"until", VMLogRequest{Until: at(15)}, []string{"one", "two"}},
			{"both", VMLogRequest{Since: at(5), Until: at(25)}, []string{"two", "three", "four"}},
			{"one line a page", VMLogRequest{Since: at(5), Until: at(25), Lines: 1}, []string{"two", "three", "four"}},
			{"since after the end", VMLogRequest{Since: at(3600)}, []string{}},
			{"until before the start", VMLogRequest{Until: at(-5)}, []string{}},
			{"until before since", VMLogRequest{Since: at(25), Until: at(5)}, []string{}},
		}
		for _, tc := range cases {
			got, _ := readPages(t, orch, tc.req)
			assert.Equal(t, tc.want, messages(got), tc.name)
		}

		// The bounds are the times the entries carry, and both are inclusive.
		all, _ := readPages(t, orch, VMLogRequest{})
		exact, _ := readPages(t, orch, VMLogRequest{Since: all[1].Timestamp, Until: all[2].Timestamp})
		assert.Equal(t, []string{"two", "three", "four"}, messages(exact))
		assert.Equal(t, []string{"three", "four", "five"}, messages(streamLogs(t, orch, VMLogOptions{Since: at(15)})))

		require.NoError(t, inst.logs.finish(path))
	})
}

// An unfinished line of a stopped machine is held to the bounds too.
func TestReadVMLogs_SinceSkipsAnUnfinishedLastLine(t *testing.T) {
	orch, _, _ := newLogVM(t, false, "one\ntwo")

	got, _ := readPages(t, orch, VMLogRequest{})
	assert.Equal(t, []string{"one", "two"}, messages(got))
	got, _ = readPages(t, orch, VMLogRequest{Since: time.Now().Add(time.Hour)})
	assert.Empty(t, got)
}

func TestReadVMLogs_TimesDoNotChange(t *testing.T) {
	orch, inst, path := newLogVM(t, true, "")
	later := newOpsOrchestrator(t)
	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, inst.logs.begin(path, func(err error) { t.Error(err) }))
		var arrived []time.Time
		for i := range 5 {
			appendSerial(t, path, fmt.Sprintf("line %d\n", i))
			arrived = append(arrived, time.Now())
			time.Sleep(7 * time.Second)
		}

		// Nobody read the log while it was written, and each line still has
		// the time it arrived, to the step of the index.
		first, _ := readPages(t, orch, VMLogRequest{})
		require.Len(t, first, 5)
		for i, e := range first {
			assert.WithinDuration(t, arrived[i], e.Timestamp, logTimeStep)
		}

		time.Sleep(time.Hour)
		appendSerial(t, path, "much later\n")
		second, _ := readPages(t, orch, VMLogRequest{Lines: 2})
		require.Len(t, second, 6)
		assert.Equal(t, first, second[:5])
		assert.Equal(t, second, streamLogs(t, orch, VMLogOptions{}))

		// Reads less than a step apart do not move a time either.
		appendSerial(t, path, "within the step\n")
		third, _ := readPages(t, orch, VMLogRequest{})
		require.Len(t, third, 7)
		assert.Equal(t, second, third[:6])
		require.NoError(t, inst.logs.finish(path))

		// The index is on disk: a restarted service gives the same times.
		insertVMInstance(t, later, "vm1", false, inst.instance.Config)
		time.Sleep(time.Hour)
		restarted, _ := readPages(t, later, VMLogRequest{})
		assert.Equal(t, third, restarted)
	})
}

func TestReadVMLogs_CursorOfAnEarlierRun(t *testing.T) {
	orch, instance := newExitingQEMUInstance(t, &fakeHost{}, "test-vm-runs")
	path := filepath.Join(instance.Config.WorkDir, "serial.log")
	require.NoError(t, os.WriteFile(path, []byte("old one\nold two\n"), 0o600))
	require.NoError(t, os.WriteFile(orch.config.QEMUBinary,
		[]byte("#!/bin/sh\nprintf 'new one\\nnew two\\nnew thr' >> '"+path+"'\nexit 1\n"), 0o755))
	ctx := context.Background()

	old, err := orch.ReadVMLogs(ctx, instance.ID, VMLogRequest{Lines: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"old one"}, messages(old.Entries))

	require.ErrorIs(t, orch.Start(ctx, instance.ID), ErrVMExitedDuringStart)
	require.NoError(t, orch.Wait(ctx, instance.ID))

	_, err = orch.ReadVMLogs(ctx, instance.ID, VMLogRequest{Cursor: old.NextCursor})
	require.ErrorIs(t, err, ErrLogPositionGone)
	var gone *LogPositionGoneError
	require.ErrorAs(t, err, &gone)

	// The error's position is the start of what is left. The process has
	// ended, so its unfinished last line is given.
	page, err := orch.ReadVMLogs(ctx, instance.ID, VMLogRequest{Cursor: gone.Oldest})
	require.NoError(t, err)
	assert.Equal(t, []string{"new one", "new two", "new thr"}, messages(page.Entries))
	assert.True(t, page.End)
}

// A transcript cut short under a machine has lost the lines a cursor points past.
func TestReadVMLogs_CursorOfAPartThatIsGone(t *testing.T) {
	orch, _, path := newLogVM(t, true, "one\ntwo\nthree\n")
	page := readPage(t, orch, VMLogRequest{})

	require.NoError(t, os.WriteFile(path, []byte("new\n"), 0o600))
	_, err := orch.ReadVMLogs(context.Background(), "vm1", VMLogRequest{Cursor: page.NextCursor})

	var gone *LogPositionGoneError
	require.ErrorAs(t, err, &gone)
	assert.Equal(t, []string{"new"}, messages(readPage(t, orch, VMLogRequest{Cursor: gone.Oldest}).Entries))
}

func TestReadVMLogs_CursorInsideALineRefused(t *testing.T) {
	orch, inst, _ := newLogVM(t, true, "one\ntwo\nthr")
	readPage(t, orch, VMLogRequest{})
	run := inst.logs.run

	for _, pos := range []int64{0, 4, 8} {
		readPage(t, orch, VMLogRequest{Cursor: encodeLogCursor(run, pos)})
	}
	valid := encodeLogCursor(run, 4)
	for name, cursor := range map[string]string{
		"first byte of a line":  encodeLogCursor(run, 1),
		"before the line's end": encodeLogCursor(run, 7),
		"in an unfinished line": encodeLogCursor(run, 11),
		"negative":              encodeLogCursor(run, -1),
		"not a cursor":          "yesterday",
		"cut short":             valid[:len(valid)-4],
	} {
		page, err := orch.ReadVMLogs(context.Background(), "vm1", VMLogRequest{Cursor: cursor})
		assert.ErrorIs(t, err, ErrInvalidLogRequest, name)
		assert.NotErrorIs(t, err, ErrLogPositionGone, name)
		assert.Nil(t, page, name)
	}
}

func TestReadVMLogs_PageBounds(t *testing.T) {
	t.Run("lines", func(t *testing.T) {
		orch, _, _ := newLogVM(t, true, strings.Join(numberedLines(5001), "\n")+"\n")
		for lines, want := range map[int]int{0: 500, 1: 1, 5000: 5000} {
			page := readPage(t, orch, VMLogRequest{Lines: lines})
			assert.Len(t, page.Entries, want)
			assert.False(t, page.End)
		}
		for _, lines := range []int{-1, 5001} {
			_, err := orch.ReadVMLogs(context.Background(), "vm1", VMLogRequest{Lines: lines})
			assert.ErrorIs(t, err, ErrInvalidLogRequest)
		}
	})

	t.Run("bytes end with a whole line", func(t *testing.T) {
		line := strings.Repeat("x", 999)
		orch, _, _ := newLogVM(t, true, strings.Repeat(line+"\n", 1500))
		_, sizes := readPages(t, orch, VMLogRequest{Lines: 5000})
		assert.Equal(t, []int{1048, 452}, sizes, "1 MiB holds 1048 lines of 1000 bytes")
	})

	t.Run("a longer line is alone", func(t *testing.T) {
		long := strings.Repeat("y", 2<<20)
		orch, _, path := newLogVM(t, true, "before\n"+long+"\nafter\n")
		got, sizes := readPages(t, orch, VMLogRequest{})
		assert.Equal(t, []int{1, 1, 1}, sizes)
		assert.Equal(t, []string{"before", long, "after"}, messages(got))

		// Unfinished, it waits like any other line.
		appendSerial(t, path, long)
		got, _ = readPages(t, orch, VMLogRequest{})
		assert.Len(t, got, 3)
	})
}

func TestReadVMLogs_Errors(t *testing.T) {
	orch := newOpsOrchestrator(t)
	insertVMInstance(t, orch, "no-transcript", true, &InstanceConfig{WorkDir: t.TempDir()})
	insertVMInstance(t, orch, "no-directory", true, nil)
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	for _, tc := range []struct {
		ctx  context.Context
		id   string
		want error
	}{
		{ctx, "", ErrInvalidInstanceID},
		{ctx, "nope", ErrInstanceNotFound},
		{ctx, "no-transcript", ErrVMLogsUnavailable},
		{ctx, "no-directory", ErrVMLogsUnavailable},
		{canceled, "no-transcript", context.Canceled},
	} {
		page, err := orch.ReadVMLogs(tc.ctx, tc.id, VMLogRequest{})
		assert.ErrorIs(t, err, tc.want)
		assert.Nil(t, page)
	}
}

// A machine that arrived by migration was not started here: its transcript is
// followed from the first read until it exits.
func TestReadVMLogs_FollowsAnAdoptedMachine(t *testing.T) {
	orch, inst, path := newLogVM(t, true, "from the source\n")
	synctest.Test(t, func(t *testing.T) {
		inst.run = &qemuRun{cancel: func() {}, done: make(chan struct{})}
		readPage(t, orch, VMLogRequest{})

		time.Sleep(time.Minute)
		appendSerial(t, path, "here\n")
		arrived := time.Now()
		time.Sleep(time.Minute)

		got := readPage(t, orch, VMLogRequest{})
		require.Equal(t, []string{"from the source", "here"}, messages(got.Entries))
		assert.WithinDuration(t, arrived, got.Entries[1].Timestamp, logTimeStep)

		// The exit ends the follow: synctest fails on a goroutine left behind.
		orch.recordExit("vm1", inst)
	})
}

func TestStreamVMLogs_SameLinesAsThePages(t *testing.T) {
	t.Run("stopped machine", func(t *testing.T) {
		orch, _, _ := newLogVM(t, false, "one\r\n\ntwo\nno end")
		got, _ := readPages(t, orch, VMLogRequest{Lines: 1})
		assert.Equal(t, []string{"one", "", "two", "no end"}, messages(got))
		assert.Equal(t, got, streamLogs(t, orch, VMLogOptions{}))
		assert.Equal(t, got[2:], streamLogs(t, orch, VMLogOptions{TailLines: 2}))
	})

	t.Run("running machine", func(t *testing.T) {
		orch, _, _ := newLogVM(t, true, "one\ntwo\nthree\nno end")
		got, _ := readPages(t, orch, VMLogRequest{Lines: 1})
		assert.Equal(t, []string{"one", "two", "three"}, messages(got))
		assert.Equal(t, got, streamLogs(t, orch, VMLogOptions{}))
		assert.Equal(t, got[1:], streamLogs(t, orch, VMLogOptions{TailLines: 2}))
		assert.Equal(t, got, streamLogs(t, orch, VMLogOptions{TailLines: 9}))
	})

	t.Run("longer than the largest page", func(t *testing.T) {
		want := numberedLines(2*maxLogPageLines + 1)
		orch, _, _ := newLogVM(t, true, strings.Join(want, "\n")+"\n")
		got, sizes := readPages(t, orch, VMLogRequest{Lines: maxLogPageLines})
		assert.Equal(t, []int{maxLogPageLines, maxLogPageLines, 1}, sizes)
		streamed := streamLogs(t, orch, VMLogOptions{})
		assert.Equal(t, want, messages(streamed))
		assert.Equal(t, got, streamed)
	})

	t.Run("a follow, across a new run", func(t *testing.T) {
		orch, inst, path := newLogVM(t, true, "one\ntw")
		cov964SwapEvents(t, func(context.Context, *QEMUOrchestrator, *qemuInstance, func(LogEntry)) error { return nil })
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var streamed []LogEntry
			done := make(chan error, 1)
			go func() {
				done <- orch.StreamVMLogs(ctx, "vm1", VMLogOptions{Follow: true}, func(e LogEntry) error {
					streamed = append(streamed, e)
					return nil
				})
			}()
			time.Sleep(5 * time.Second)
			appendSerial(t, path, "o\nthree\n")
			time.Sleep(5 * time.Second)
			before, _ := readPages(t, orch, VMLogRequest{})
			assert.Equal(t, []string{"one", "two", "three"}, messages(before))

			require.NoError(t, inst.logs.begin(path, func(err error) { t.Error(err) }))
			appendSerial(t, path, "next run\n")
			time.Sleep(5 * time.Second)
			after, _ := readPages(t, orch, VMLogRequest{})
			assert.Equal(t, []string{"next run"}, messages(after))

			require.NoError(t, inst.logs.finish(path))
			cancel()
			require.NoError(t, <-done)
			assert.Equal(t, append(before, after...), streamed)
		})
	})
}
