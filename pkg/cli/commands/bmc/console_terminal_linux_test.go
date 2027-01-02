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

package bmc

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// withTerminal makes stdin a pseudo-terminal for the test and returns the side
// that types on it.
func withTerminal(t *testing.T) *os.File {
	t.Helper()
	keys, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	require.NoError(t, unix.IoctlSetPointerInt(int(keys.Fd()), unix.TIOCSPTLCK, 0))
	number, err := unix.IoctlGetInt(int(keys.Fd()), unix.TIOCGPTN)
	require.NoError(t, err)
	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	require.NoError(t, err)

	orig := os.Stdin
	os.Stdin = terminal
	t.Cleanup(func() {
		os.Stdin = orig
		// The closed side of the keys ends a read that still waits.
		assert.NoError(t, keys.Close())
		assert.NoError(t, terminal.Close())
	})
	return keys
}

func terminalState(t *testing.T, terminal *os.File) unix.Termios {
	t.Helper()
	state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	require.NoError(t, err)
	return *state
}

func TestConsoleCommand_TerminalIsRestored(t *testing.T) {
	lost := status.Error(codes.Unavailable, "the controller went away")
	for _, tc := range []struct {
		name      string
		hangupErr error
		closeErr  error
		// leave ends the session.
		leave   func(t *testing.T, keys *os.File)
		wantErr string
	}{
		{name: "the disconnect key", leave: typeKeys("\x1d")},
		{name: "a terminating signal", leave: sendSignal(syscall.SIGTERM)},
		{name: "an interrupt signal", leave: sendSignal(syscall.SIGINT)},
		{name: "a closed terminal window", leave: sendSignal(syscall.SIGHUP)},
		{name: "the end of the stream", leave: typeKeys("bye")},
		{name: "a broken stream", hangupErr: lost, leave: typeKeys("bye"), wantErr: "the controller went away"},
		{name: "a session that does not close", closeErr: lost, leave: typeKeys("\x1d"), wantErr: "the controller went away"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := withTerminal(t)
			terminal := os.Stdin
			before := terminalState(t, terminal)
			require.NotZero(t, before.Lflag&unix.ICANON)

			d := newConsoleDaemon()
			d.hangup, d.hangupErr, d.closeErr = "bye", tc.hangupErr, tc.closeErr
			getFlags := d.serve(t)

			type result struct {
				out string
				err error
			}
			done := make(chan result, 1)
			go func() {
				out, err := runBMC(t, getFlags, "console", "--profile-id", "7")
				done <- result{out, err}
			}()

			require.Eventually(t, func() bool {
				return terminalState(t, terminal).Lflag&unix.ICANON == 0
			}, consoleWait, 5*time.Millisecond, "the terminal never went to raw mode")
			typeKeys("ls\r")(t, keys)
			require.Eventually(t, func() bool {
				_, typed, _ := d.got()
				return strings.Contains(typed, "ls\r")
			}, consoleWait, 5*time.Millisecond, "the daemon never got the keys")
			tc.leave(t, keys)

			var got result
			select {
			case got = <-done:
			case <-time.After(consoleWait):
				t.Fatal("the command did not return")
			}
			assert.Equal(t, before, terminalState(t, terminal))
			d.requireEnded(t)
			_, typed, _ := d.got()
			assert.NotContains(t, typed, "\x1d")
			if tc.wantErr == "" {
				require.NoError(t, got.err)
			} else {
				require.ErrorContains(t, got.err, tc.wantErr)
			}
		})
	}
}

func typeKeys(text string) func(*testing.T, *os.File) {
	return func(t *testing.T, keys *os.File) {
		t.Helper()
		_, err := keys.WriteString(text)
		require.NoError(t, err)
	}
}

func sendSignal(sig syscall.Signal) func(*testing.T, *os.File) {
	return func(t *testing.T, _ *os.File) {
		t.Helper()
		keepTestAlive(t, sig)
		require.NoError(t, syscall.Kill(os.Getpid(), sig))
	}
}
