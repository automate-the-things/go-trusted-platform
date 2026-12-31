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

package firstboot

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The tests of this file check how the software TPM is started, awaited, stopped
// and how its state is copied.

func TestStartSwtpm_StartFailure(t *testing.T) {
	useCommands(t)
	swap(t, &hostStartProcess, func(*exec.Cmd) error { return errSeam })
	e := newFakeExecutor(nil, DefaultConfig())

	cmd, err := e.startSwtpm(t.TempDir())
	if cmd != nil || !errors.Is(err, errSeam) {
		t.Fatalf("startSwtpm = %v, %v; want the start failure", cmd, err)
	}
}

func TestStopSwtpm_NilAndExited(t *testing.T) {
	e := newFakeExecutor(nil, DefaultConfig())
	e.stopSwtpm(nil)
	e.stopSwtpm(&exec.Cmd{})

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	e.stopSwtpm(cmd)
	if cmd.ProcessState == nil {
		t.Fatal("stopSwtpm returned before the child was reaped")
	}
}

func TestWaitForSocket(t *testing.T) {
	e := newFakeExecutor(nil, DefaultConfig())
	swap(t, &hostIsSocket, func(string) bool { return true })
	if err := e.waitForSocket("/run/x.sock", time.Second); err != nil {
		t.Fatalf("waitForSocket: %v", err)
	}

	swap(t, &hostIsSocket, func(string) bool { return false })
	var msg *MessageError
	if err := e.waitForSocket("/run/x.sock", 0); !errors.As(err, &msg) {
		t.Fatalf("waitForSocket error = %v, want a timeout MessageError", err)
	}
}

func TestCopySwtpmState(t *testing.T) {
	useHostRoot(t)
	e := newFakeExecutor(nil, DefaultConfig())
	state := t.TempDir()
	for name, data := range map[string]string{"tpm2-00.permall": "p", "swtpm.sock": "s", "swtpm.sock.ctrl": "c"} {
		if err := os.WriteFile(filepath.Join(state, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(state, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := e.copySwtpmState(state); err != nil {
		t.Fatalf("copySwtpmState: %v", err)
	}
	entries, err := os.ReadDir(hostPath(EFISwtpmStateDir))
	if err != nil || len(entries) != 1 || entries[0].Name() != "tpm2-00.permall" {
		t.Fatalf("copied %v, %v; want only the state file", entries, err)
	}

	var wrapped *WrappedError
	if err := e.copySwtpmState(filepath.Join(state, "missing")); !errors.As(err, &wrapped) || wrapped.Msg != "failed to read swtpm state directory" {
		t.Fatalf("missing dir: err = %v", err)
	}
}
