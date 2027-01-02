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
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeSerial(t *testing.T, workDir, content string) string {
	t.Helper()
	path := filepath.Join(workDir, "serial.log")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

// serialSource is the log at path of a machine that runs, or has stopped.
func serialSource(path string, stopped bool) *vmLogSource {
	return &vmLogSource{log: &serialLog{}, path: path, stopped: func() bool { return stopped }}
}

// readSerial reads the last n lines of the transcript at path, or all of them
// when n is 0, and returns the position after them.
func readSerial(path string, stopped bool, n int) ([]string, int64, error) {
	src := serialSource(path, stopped)
	span, err := src.tail(n)
	if err != nil {
		return nil, 0, err
	}
	part, err := src.read(span)
	if err != nil {
		return nil, 0, err
	}
	return messages(part.entries), part.next, nil
}

func TestReadSerialBacklog(t *testing.T) {
	dir := t.TempDir()
	path := writeSerial(t, dir, "line1\nline2\nline3\n")

	lines, offset, err := readSerial(path, false, 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"line1", "line2", "line3"}, lines)
	assert.Equal(t, int64(18), offset)

	tail, _, err := readSerial(path, false, 2)
	require.NoError(t, err)
	assert.Equal(t, []string{"line2", "line3"}, tail)

	_, _, err = readSerial(filepath.Join(dir, "missing"), false, 0)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestSplitLines(t *testing.T) {
	split := func(content string) []string {
		lines, _, err := readSerial(writeSerial(t, t.TempDir(), content), true, 0)
		require.NoError(t, err)
		return lines
	}
	assert.Empty(t, split(""))
	assert.Equal(t, []string{"a", "b"}, split("a\nb\n"))
	assert.Equal(t, []string{"a", "b"}, split("a\nb"))
	assert.Equal(t, []string{"a"}, split("a\r\n"))
}

func TestSerialTailer_Poll(t *testing.T) {
	path := writeSerial(t, t.TempDir(), "first\n")
	src := serialSource(path, false)
	span := logSpan{lines: maxLogPageLines}
	poll := func() []string {
		part, err := src.read(span)
		require.NoError(t, err)
		span.run, span.from = part.run, part.next
		return messages(part.entries)
	}
	assert.Equal(t, []string{"first"}, poll())

	// No new data.
	assert.Empty(t, poll())

	// Append a complete line and a partial line.
	appendSerial(t, path, "second\npart")
	assert.Equal(t, []string{"second"}, poll())

	// Complete the partial line.
	appendSerial(t, path, "ial\n")
	assert.Equal(t, []string{"partial"}, poll())
}

func TestStreamVMLogs_BacklogNonFollow(t *testing.T) {
	orch := newOpsOrchestrator(t)
	wd := t.TempDir()
	writeSerial(t, wd, "boot line 1\nboot line 2\n")
	insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: wd})

	var got []LogEntry
	err := orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{}, func(e LogEntry) error {
		got = append(got, e)
		return nil
	})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "boot line 1", got[0].Message)
	assert.Equal(t, "serial", got[0].Source)
}

func TestStreamVMLogs_Errors(t *testing.T) {
	orch := newOpsOrchestrator(t)

	t.Run("empty id", func(t *testing.T) {
		err := orch.StreamVMLogs(context.Background(), "", VMLogOptions{}, func(LogEntry) error { return nil })
		assert.ErrorIs(t, err, ErrInvalidInstanceID)
	})

	t.Run("nil sink", func(t *testing.T) {
		insertVMInstance(t, orch, "vm-sink", true, &InstanceConfig{WorkDir: t.TempDir()})
		err := orch.StreamVMLogs(context.Background(), "vm-sink", VMLogOptions{}, nil)
		assert.Error(t, err)
	})

	t.Run("not found", func(t *testing.T) {
		err := orch.StreamVMLogs(context.Background(), "nope", VMLogOptions{}, func(LogEntry) error { return nil })
		assert.ErrorIs(t, err, ErrInstanceNotFound)
	})

	t.Run("missing transcript non-follow", func(t *testing.T) {
		insertVMInstance(t, orch, "vm-nolog", true, &InstanceConfig{WorkDir: t.TempDir()})
		err := orch.StreamVMLogs(context.Background(), "vm-nolog", VMLogOptions{}, func(LogEntry) error { return nil })
		assert.ErrorIs(t, err, ErrVMLogsUnavailable)
	})
}

func TestStreamVMLogs_Follow(t *testing.T) {
	orch := newOpsOrchestrator(t)
	wd := t.TempDir()
	path := writeSerial(t, wd, "initial\n")
	insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: wd})

	// Seam QMP events to emit one synthetic lifecycle event.
	origSub := subscribeVMLifecycleEvents
	subscribeVMLifecycleEvents = func(ctx context.Context, o *QEMUOrchestrator, inst *qemuInstance, emit func(LogEntry)) error {
		emit(LogEntry{Timestamp: time.Now(), Level: "EVENT", Message: "qmp event: SHUTDOWN", Source: "qmp"})
		return nil
	}
	origInterval := followPollInterval
	followPollInterval = 5 * time.Millisecond
	t.Cleanup(func() {
		subscribeVMLifecycleEvents = origSub
		followPollInterval = origInterval
	})

	var (
		mu   sync.Mutex
		got  []LogEntry
		sawE = make(chan struct{}, 1)
		sawS = make(chan struct{}, 1)
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- orch.StreamVMLogs(ctx, "vm1", VMLogOptions{Follow: true}, func(e LogEntry) error {
			mu.Lock()
			got = append(got, e)
			mu.Unlock()
			switch {
			case e.Source == "qmp":
				select {
				case sawE <- struct{}{}:
				default:
				}
			case e.Message == "appended":
				select {
				case sawS <- struct{}{}:
				default:
				}
			}
			return nil
		})
	}()

	// Append a new serial line after the follow has started.
	require.Eventually(t, func() bool {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return false
		}
		_, _ = f.WriteString("appended\n")
		_ = f.Close()
		return true
	}, time.Second, 5*time.Millisecond)

	waitCh(t, sawE, "qmp event")
	waitCh(t, sawS, "appended serial line")

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("follow did not return after cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	assert.NotEmpty(t, got)
}

func waitCh(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

var errCov964Sink = &MessageError{Msg: "fake log sink failure"}

var errCov964Events = &MessageError{Msg: "fake QMP event subscription failure"}

// cov964LogVM inserts a VM whose work directory holds the given serial
// transcript; a nil transcript leaves serial.log absent.
func cov964LogVM(t *testing.T, transcript []byte) (*QEMUOrchestrator, string) {
	t.Helper()
	orch := newOpsOrchestrator(t)
	wd := t.TempDir()
	if transcript != nil {
		require.NoError(t, os.WriteFile(filepath.Join(wd, "serial.log"), transcript, 0o600))
	}
	insertVMInstance(t, orch, "vm1", true, &InstanceConfig{WorkDir: wd})
	return orch, wd
}

// cov964SwapEvents replaces the QMP lifecycle subscription for one test.
func cov964SwapEvents(t *testing.T, fn func(context.Context, *QEMUOrchestrator, *qemuInstance, func(LogEntry)) error) {
	t.Helper()
	prev := subscribeVMLifecycleEvents
	subscribeVMLifecycleEvents = fn
	t.Cleanup(func() { subscribeVMLifecycleEvents = prev })
}

func TestCov964_StreamVMLogsBacklog(t *testing.T) {
	t.Run("no work directory", func(t *testing.T) {
		orch := newOpsOrchestrator(t)
		insertVMInstance(t, orch, "vm1", true, nil)
		err := orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{}, func(LogEntry) error { return nil })
		assert.ErrorIs(t, err, ErrVMLogsUnavailable)
	})

	t.Run("transcript is unreadable", func(t *testing.T) {
		orch, wd := cov964LogVM(t, nil)
		require.NoError(t, os.Mkdir(filepath.Join(wd, "serial.log"), 0o700))
		err := orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{}, func(LogEntry) error { return nil })
		cov964WrappedMsg(t, err, "failed to read serial transcript")
		assert.NotErrorIs(t, err, ErrVMLogsUnavailable)
	})

	t.Run("sink error stops the backlog", func(t *testing.T) {
		orch, _ := cov964LogVM(t, []byte("first\nsecond\n"))
		var got []string
		err := orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{}, func(e LogEntry) error {
			got = append(got, e.Message)
			return errCov964Sink
		})
		assert.ErrorIs(t, err, errCov964Sink)
		assert.Equal(t, []string{"first"}, got)
	})

	t.Run("since filter drops older entries", func(t *testing.T) {
		orch, _ := cov964LogVM(t, []byte("first\nsecond\n"))
		calls := 0
		err := orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{Since: time.Now().Add(time.Hour)}, func(LogEntry) error {
			calls++
			return nil
		})
		require.NoError(t, err)
		assert.Zero(t, calls)
	})
}

func TestCov964_FollowVMLogs(t *testing.T) {
	t.Run("transcript created after follow starts", func(t *testing.T) {
		orch, wd := cov964LogVM(t, nil)
		// The subscription fails, which must not stop the serial tail. It runs
		// once follow has begun, so it is where the transcript first appears.
		cov964SwapEvents(t, func(context.Context, *QEMUOrchestrator, *qemuInstance, func(LogEntry)) error {
			if err := os.WriteFile(filepath.Join(wd, "serial.log"), []byte("boot ok\n"), 0o600); err != nil {
				return err
			}
			return errCov964Events
		})

		var got []LogEntry
		var err error
		synctest.Test(t, func(*testing.T) {
			err = orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{Follow: true}, func(e LogEntry) error {
				got = append(got, e)
				return errCov964Sink
			})
		})
		assert.ErrorIs(t, err, errCov964Sink)
		require.Len(t, got, 1)
		assert.Equal(t, "boot ok", got[0].Message)
		assert.Equal(t, "serial", got[0].Source)
	})

	t.Run("lifecycle event sink error", func(t *testing.T) {
		orch, _ := cov964LogVM(t, []byte{})
		cov964SwapEvents(t, func(_ context.Context, _ *QEMUOrchestrator, _ *qemuInstance, emit func(LogEntry)) error {
			emit(LogEntry{Source: "qmp", Message: "STOP"})
			return nil
		})

		var got []string
		var err error
		synctest.Test(t, func(*testing.T) {
			err = orch.StreamVMLogs(context.Background(), "vm1", VMLogOptions{Follow: true}, func(e LogEntry) error {
				got = append(got, e.Message)
				return errCov964Sink
			})
		})
		assert.ErrorIs(t, err, errCov964Sink)
		assert.Equal(t, []string{"STOP"}, got)
	})
}

// A follower whose transcript was cut off, as a restart of the machine does,
// reads the shorter file from its beginning.
func TestStreamVMLogs_FollowReadsACutTranscriptFromItsBeginning(t *testing.T) {
	orch, wd := cov964LogVM(t, []byte("first boot one\nfirst boot two\nfirst boot three\n"))
	path := filepath.Join(wd, "serial.log")
	cov964SwapEvents(t, func(context.Context, *QEMUOrchestrator, *qemuInstance, func(LogEntry)) error { return nil })

	var got []string
	var err error
	synctest.Test(t, func(t *testing.T) {
		// The time is the bubble's: a line that never comes ends the test at once.
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		err = orch.StreamVMLogs(ctx, "vm1", VMLogOptions{Follow: true}, func(e LogEntry) error {
			got = append(got, e.Message)
			switch e.Message {
			case "first boot three":
				go func() {
					// The follower is waiting for its next look by now.
					synctest.Wait()
					assert.NoError(t, os.WriteFile(path, []byte("second boot\n"), 0o600))
				}()
			case "second boot":
				go func() {
					synctest.Wait()
					appendSerial(t, path, "goes on\n")
				}()
			case "goes on":
				return errCov964Sink
			}
			return nil
		})
	})
	assert.ErrorIs(t, err, errCov964Sink)
	assert.Equal(t, []string{"first boot one", "first boot two", "first boot three", "second boot", "goes on"}, got)
}
