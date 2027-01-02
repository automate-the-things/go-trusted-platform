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
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
)

// consoleWait bounds the wait for something that happens at once.
const consoleWait = 20 * time.Second

// consoleDaemon serves one console session. It sends back what is typed.
type consoleDaemon struct {
	// refuse, when set, is returned instead of a console.
	refuse error
	// hangup is the input after which the session ends with hangupErr.
	hangup    string
	hangupErr error
	// closeErr is how the session ends when the client closes it.
	closeErr error

	ended chan struct{}

	mu      sync.Mutex
	profile uint64
	typed   []byte
	breaks  int
}

func newConsoleDaemon() *consoleDaemon { return &consoleDaemon{ended: make(chan struct{})} }

func (d *consoleDaemon) attach(stream platformv1.BMCService_AttachConsoleServer) error {
	defer close(d.ended)
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.profile = first.GetProfileId()
	d.mu.Unlock()
	if d.refuse != nil {
		return d.refuse
	}
	if err := stream.Send(&platformv1.BMCConsoleOutput{}); err != nil {
		return err
	}
	for {
		in, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return d.closeErr
		}
		if err != nil {
			return err
		}
		d.mu.Lock()
		if in.GetSerialBreak() {
			d.breaks++
		}
		d.typed = append(d.typed, in.GetData()...)
		hangup := d.hangup != "" && bytes.Contains(d.typed, []byte(d.hangup))
		d.mu.Unlock()
		if len(in.GetData()) > 0 {
			if err := stream.Send(&platformv1.BMCConsoleOutput{Data: in.GetData()}); err != nil {
				return err
			}
		}
		if hangup {
			return d.hangupErr
		}
	}
}

// serve starts the daemon and returns the flags that reach it.
func (d *consoleDaemon) serve(t *testing.T) func() *cli.CommonFlags {
	t.Helper()
	table, _ := serveInProcBMC(t, &inProcBMCServer{attach: d.attach})
	return table
}

func (d *consoleDaemon) got() (profile uint64, typed string, breaks int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.profile, string(d.typed), d.breaks
}

// requireEnded fails unless the session has ended on the daemon already.
func (d *consoleDaemon) requireEnded(t *testing.T) {
	t.Helper()
	select {
	case <-d.ended:
	case <-time.After(consoleWait):
		t.Fatal("the daemon still holds the console")
	}
}

// keepTestAlive takes sig for the rest of the test, so that a command that
// does not handle it fails the test instead of ending the test binary.
func keepTestAlive(t *testing.T, sig os.Signal) {
	t.Helper()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sig)
	t.Cleanup(func() { signal.Stop(ch) })
}

// captureUntil runs the console command with a log file until the file holds
// want, then stops it with SIGTERM.
func captureUntil(t *testing.T, getFlags func() *cli.CommonFlags, want string, args ...string) error {
	t.Helper()
	keepTestAlive(t, syscall.SIGTERM)
	logFile := filepath.Join(t.TempDir(), "console.log")
	done := make(chan error, 1)
	go func() {
		_, err := runBMC(t, getFlags, append(args, "--log-file", logFile)...)
		done <- err
	}()
	deadline := time.After(consoleWait)
	for {
		if text, err := os.ReadFile(logFile); err == nil && strings.Contains(string(text), want) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the capture ended early: %v", err)
		case <-deadline:
			t.Fatalf("the log never held %q", want)
		case <-time.After(5 * time.Millisecond):
		}
	}
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	select {
	case err := <-done:
		return err
	case <-time.After(consoleWait):
		t.Fatal("the capture did not stop")
		return nil
	}
}

func TestConsoleCommand_ThroughTheDaemon(t *testing.T) {
	withStdin(t, "")

	t.Run("a break is sent and the session ends", func(t *testing.T) {
		d := newConsoleDaemon()
		_, err := runBMC(t, d.serve(t), "console", "--profile-id", "7", "--send-break")
		require.NoError(t, err)
		d.requireEnded(t)
		profile, typed, breaks := d.got()
		assert.Equal(t, uint64(7), profile)
		assert.Empty(t, typed)
		assert.Equal(t, 1, breaks)
	})

	t.Run("the strings are typed and the output is in the log file", func(t *testing.T) {
		d := newConsoleDaemon()
		d.hangup = "boot\r"
		logFile := filepath.Join(t.TempDir(), "console.log")
		_, err := runBMC(t, d.serve(t), "console", "--profile-id", "7", "--log-file", logFile,
			"--send", `reset\r`, "--send", `boot\r`, "--send-delay", "1ms")
		require.NoError(t, err)
		text, err := os.ReadFile(logFile)
		require.NoError(t, err)
		assert.Equal(t, "reset\rboot\r", string(text))
		info, err := os.Stat(logFile)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("the output goes to stdout without a terminal or a log file", func(t *testing.T) {
		d := newConsoleDaemon()
		d.hangup = "boot"
		out, err := runBMC(t, d.serve(t), "console", "--profile-id", "7", "--send", "boot")
		require.NoError(t, err)
		assert.Equal(t, "boot", out)
	})

	t.Run("a signal stops the capture and ends the session", func(t *testing.T) {
		d := newConsoleDaemon()
		require.NoError(t, captureUntil(t, d.serve(t), "boot", "console", "--profile-id", "7", "--send", "boot"))
		d.requireEnded(t)
	})

	t.Run("a session that does not close is reported", func(t *testing.T) {
		for _, run := range []struct {
			name string
			run  func(t *testing.T, getFlags func() *cli.CommonFlags) error
		}{
			{"after a break", func(t *testing.T, getFlags func() *cli.CommonFlags) error {
				stderr, err := captureStderr(t, func() error {
					_, err := runBMC(t, getFlags, "console", "--profile-id", "7", "--send-break")
					return err
				})
				assert.NotContains(t, stderr, "serial break sent")
				return err
			}},
			{"after a capture", func(t *testing.T, getFlags func() *cli.CommonFlags) error {
				return captureUntil(t, getFlags, "boot", "console", "--profile-id", "7", "--send", "boot")
			}},
		} {
			t.Run(run.name, func(t *testing.T) {
				d := newConsoleDaemon()
				d.closeErr = status.Error(codes.Internal, "the controller still holds the console")
				err := run.run(t, d.serve(t))
				var failed *bmcsvc.ErrConsoleFailed
				require.ErrorAs(t, err, &failed)
				assert.ErrorContains(t, err, "the controller still holds the console")
			})
		}
	})

	t.Run("a broken stream is an error", func(t *testing.T) {
		d := newConsoleDaemon()
		d.hangup = "boot"
		d.hangupErr = status.Error(codes.Unavailable, "the controller went away")
		_, err := runBMC(t, d.serve(t), "console", "--profile-id", "7", "--send", "boot")
		var failed *bmcsvc.ErrConsoleFailed
		require.ErrorAs(t, err, &failed)
		assert.ErrorContains(t, err, "the controller went away")
	})

	t.Run("a refused console is an error", func(t *testing.T) {
		d := newConsoleDaemon()
		d.refuse = status.Error(codes.FailedPrecondition, "the console is in use")
		_, err := runBMC(t, d.serve(t), "console", "--profile-id", "7")
		var activate ErrBMCConsoleActivate
		require.ErrorAs(t, err, &activate)
		assert.ErrorContains(t, err, "the console is in use")
	})

	t.Run("a console without output is a warning", func(t *testing.T) {
		stderr, err := captureStderr(t, func() error {
			return runConsoleLogMode(t.Context(), silentConsole{}, "")
		})
		require.NoError(t, err)
		assert.Contains(t, stderr, "WARNING")
		assert.NotContains(t, stderr, "payload instance 0x")
	})

	t.Run("flags", func(t *testing.T) {
		getFlags := newConsoleDaemon().serve(t)
		for _, tc := range []struct {
			name string
			args []string
			want error
		}{
			{"no profile and no host", nil, ErrProfileIDRequired{}},
			{"a profile and a host", withArgs(standaloneIPMIArgs, "--profile-id", "7"), &ErrBMCFlagConflict{}},
			{"a payload instance", []string{"--profile-id", "7", "--sol-instance", "2", "--send-break"}, &ErrBMCFlagConflict{}},
			{"a profile that is no number", []string{"--profile-id", "node"}, &ErrProfileIDParseFailed{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := runBMC(t, getFlags, append([]string{"console"}, tc.args...)...)
				switch want := tc.want.(type) {
				case *ErrBMCFlagConflict:
					require.ErrorAs(t, err, want)
				case *ErrProfileIDParseFailed:
					require.ErrorAs(t, err, want)
				default:
					require.ErrorIs(t, err, want)
				}
			})
		}
	})
}

// silentConsole is a daemon console that ends without output.
type silentConsole struct{}

func (silentConsole) Read([]byte) (int, error) { return 0, io.EOF }
func (silentConsole) BytesReceived() uint64    { return 0 }

func TestConsoleEnd(t *testing.T) {
	lost := errors.New("the controller went away")
	closedPipe := &bmcsvc.ErrConsoleFailed{ProfileID: 7, Cause: io.ErrClosedPipe}
	assert.NoError(t, consoleEnd(nil, nil))
	assert.Equal(t, lost, consoleEnd(nil, lost))
	assert.Equal(t, io.ErrUnexpectedEOF, consoleEnd(io.ErrUnexpectedEOF, lost))
	assert.Equal(t, lost, consoleEnd(closedPipe, lost), "a write to an ended session does not say why it ended")
	assert.Equal(t, error(closedPipe), consoleEnd(closedPipe, nil))
}

func TestConsoleCommand_TransportWithoutConsoleIsRefused(t *testing.T) {
	withStdin(t, "")
	remote := func(override, protocol string) func() *cli.CommonFlags {
		return func() *cli.CommonFlags {
			return &cli.CommonFlags{GetContext: func() (*cli.Context, error) {
				return &cli.Context{
					Name:     "test",
					Type:     cli.ContextTypeRemote,
					Protocol: override,
					Remote:   &cli.RemoteContext{Server: "127.0.0.1:1", Protocol: protocol},
				}, nil
			}}
		}
	}
	for _, transport := range []string{"rest", "quic", "mcp"} {
		for name, getFlags := range map[string]func() *cli.CommonFlags{
			"from the flag":    remote(transport, "grpc"),
			"from the context": remote("", transport),
		} {
			t.Run(transport+" "+name, func(t *testing.T) {
				_, err := runBMC(t, getFlags, "console", "--profile-id", "7", "--send-break")
				var refused ErrBMCConsoleTransport
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, transport, refused.Transport)
				assert.ErrorContains(t, err, transport)
				assert.ErrorContains(t, err, "--transport grpc")
			})
		}
	}
}

func TestConsoleCommand_Standalone(t *testing.T) {
	withStdin(t, "")
	password := strings.Repeat("console-", 2)
	sim, err := rmcpsim.New(rmcpsim.Options{Addr: "127.0.0.1:0", Username: "admin", Password: password})
	require.NoError(t, err)
	require.NoError(t, sim.Start())
	t.Cleanup(sim.Stop)

	args := []string{
		"console", "--bmc-host", "127.0.0.1", "--bmc-port", strconv.Itoa(sim.LocalAddr().Port),
		"--bmc-user", "admin", "--bmc-pass", password, "--bmc-protocol", "ipmi",
	}
	// Standalone mode needs no platformctl context.
	noContext := func() *cli.CommonFlags { return &cli.CommonFlags{} }

	// The controller has one console, so each run also shows that the one
	// before it closed its session.
	_, err = runBMC(t, noContext, withArgs(args, "--send-break")...)
	require.NoError(t, err)
	require.NoError(t, captureUntil(t, noContext, "reset\rboot",
		withArgs(args, "--send", `reset\r`, "--send", "boot", "--send-delay", "1ms")...))
	_, err = runBMC(t, noContext, withArgs(args, "--send-break", "--sol-instance", "1")...)
	require.NoError(t, err)
}
