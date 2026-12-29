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

package qemu

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// logSignal is a log writer that closes seen at the first line with text.
type logSignal struct {
	text string
	seen chan struct{}
	once sync.Once
}

func (l *logSignal) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(l.text)) {
		l.once.Do(func() { close(l.seen) })
	}
	return len(p), nil
}

// TestWait_OldProcessExitLeavesTheNewRunAlone stops a VM whose process ignores
// SIGTERM, starts it again, and lets the old process exit: the pending Wait of
// the first run must not mark the second one stopped or remove its sockets.
func TestWait_OldProcessExitLeavesTheNewRunAlone(t *testing.T) {
	vm := newSleepingIncomingVM(t)
	vm.config.SerialConsole = false
	bin := vm.config.QEMUBinary
	script := "#!/bin/sh\ntrap '' TERM\n: > \"$0.ready\"\nexec sleep 60\n"
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o755))
	waiting := &logSignal{text: "Waiting for VM to exit", seen: make(chan struct{})}
	vm.logger = logging.NewLogger(slog.LevelDebug, waiting)

	require.NoError(t, vm.Start(context.Background(), string(BootModeBoot)))
	killOld := vm.ProcessKiller()
	t.Cleanup(func() { _ = killOld() })
	require.Eventually(t, func() bool {
		_, err := os.Stat(bin + ".ready")
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "the process did not install its trap")

	oldExit := make(chan error, 1)
	go func() { oldExit <- vm.Wait() }()
	select {
	case <-waiting.seen:
	case <-time.After(10 * time.Second):
		t.Fatal("Wait did not start")
	}

	require.NoError(t, vm.Stop())
	require.NoError(t, vm.Start(context.Background(), string(BootModeBoot)))
	t.Cleanup(func() { _ = vm.Kill(); _ = vm.Wait() })
	sockets := vm.runtimeDir
	require.DirExists(t, sockets)

	require.NoError(t, killOld())
	select {
	case err := <-oldExit:
		require.ErrorIs(t, err, ErrQEMUFailed)
	case <-time.After(10 * time.Second):
		t.Fatal("the first run's Wait did not return")
	}

	require.True(t, vm.IsRunning(), "the first run's exit marked the second run stopped")
	require.DirExists(t, sockets, "the first run's exit removed the second run's sockets")
	require.NoError(t, vm.Kill(), "Kill refused the second run's process")
}
