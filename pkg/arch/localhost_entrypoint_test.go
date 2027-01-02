// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package arch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// platformdReady is what the entrypoints take for a successful first start.
const platformdReady = "Platform daemon running with webservices."

// platformdStub records which of its descriptors name the pipe INIT_PIPE, and
// then its arguments. An --init start then fails with the message INIT_FAILURE,
// or says INIT_READY and serves until it is stopped.
const platformdStub = `#!/bin/bash
for fd in /proc/$$/fd/*; do
  [ "$fd" -ef "$INIT_PIPE" ] && echo "${fd##*/}" >> "$PIPE_FDS_LOG"
done
if [ "$1" = --init ] && [ -n "$INIT_FAILURE" ]; then
  echo "init" >> "$STUB_LOG"
  echo "$INIT_FAILURE" >&2
  exit 3
fi
trap 'echo stopped >> "$STUB_LOG"; exit 0' TERM
[ "$1" = --init ] && echo "init" >> "$STUB_LOG" || echo "$*" >> "$STUB_LOG"
[ "$1" = --init ] && [ -n "$INIT_READY" ] && echo "$INIT_READY" >&2
while :; do sleep 0.05; done
`

// signalingMkfifo sends its caller the stop signal: at that point the client's
// and the server's first start have installed their trap and have no platformd.
const signalingMkfifo = `#!/bin/bash
kill -TERM "$PPID"
PATH="${PATH#*:}"
exec mkfifo "$@"
`

// lateReader is a BASH_ENV file. It holds the first command of the entrypoint's
// background shell, which reads platformd's output, until the entrypoint has
// closed descriptor 3, its own hold on the pipe. The background shell records in
// READER_LOG what it saw, and the entrypoint goes on once that shell has looked
// at its descriptors, so the record does not depend on which of them is faster.
// The server's background shell is held only after its redirections: a pipe that
// it opens itself shows as one that the entrypoint did not open for it, or as
// one that it does not share: markInput sets O_APPEND (02000), which has no
// effect on a read, on the standard input of the background shell, and the flag
// shows on the entrypoint's descriptor only when both are the same open of the
// pipe. The test binary sets it, because not every dd applies iflag=append to its
// standard input. A mark that could not be set has its own line in the record.
const lateReader = `set -T
trap 'if [ "$BASH_SUBSHELL" -gt 0 ]; then
  if [ -z "$reader_held" ]; then
    reader_held=true
    MARK_INPUT=true "$MARK_INPUT_BIN" || echo "the input of this shell has no mark" >> "$READER_LOG"
    for fd in /proc/$$/fd/*; do
      if [ "$fd" -ef "$INIT_PIPE" ] && [ "${fd##*/}" != 3 ]; then
        reader_held=given
        while read -r key value; do
          [ "$key" = flags: ] && (( value & 02000 )) && reader_shares=true
        done < "/proc/$$/fdinfo/${fd##*/}"
      fi
    done
    [ "/proc/$$/fd/3" -ef "$INIT_PIPE" ] && echo "entrypoint holds the pipe" >> "$READER_LOG" ||
      echo "entrypoint does not hold the pipe" >> "$READER_LOG"
    [ "$reader_held" = given ] && echo "entrypoint opened the pipe for the reader" >> "$READER_LOG"
    [ "$reader_shares" = true ] && echo "this shell shares the descriptor of the entrypoint" >> "$READER_LOG"
    while [ "/proc/$$/fd/3" -ef "$INIT_PIPE" ]; do sleep 0.05; done
    [ -e "/proc/$$/fd/1" ] && [ ! -e "/proc/$$/fd/3" ] && echo "entrypoint closed the pipe" >> "$READER_LOG"
    [ "/proc/$BASHPID/fd/0" -ef "$INIT_PIPE" ] && echo "this shell reads the pipe" >> "$READER_LOG"
  fi
elif [ -n "$!" ]; then
  while [ ! -s "$READER_LOG" ]; do sleep 0.05; done
fi' DEBUG
`

// lateReaderLog is what lateReader records when the reader was late.
const lateReaderLog = `entrypoint holds the pipe
entrypoint opened the pipe for the reader
` + readerSharesPipe + `entrypoint closed the pipe
this shell reads the pipe
`

// readerSharesPipe is the line for a reader whose standard input is a duplicate
// of the descriptor that the entrypoint opened, not an open of its own.
const readerSharesPipe = "this shell shares the descriptor of the entrypoint\n"

// markInputEnv makes the test binary run markInput in place of the tests.
const markInputEnv = "MARK_INPUT"

func init() {
	if os.Getenv(markInputEnv) == "" {
		return
	}
	if err := markInput(); err != nil {
		fmt.Fprintln(os.Stderr, "mark the standard input:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// markInput sets O_APPEND on the open file description of the standard input,
// so every descriptor that shares it shows the flag, and checks that it is set.
func markInput() error {
	flags, err := unix.FcntlInt(0, unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if _, err = unix.FcntlInt(0, unix.F_SETFL, flags|unix.O_APPEND); err != nil {
		return err
	}
	if flags, err = unix.FcntlInt(0, unix.F_GETFL, 0); err != nil {
		return err
	}
	if flags&unix.O_APPEND == 0 {
		return errors.New("O_APPEND is not set")
	}
	return nil
}

// localhostExample is one entrypoint of examples/docker/localhost, run on the
// host with the container's paths below a temporary root.
type localhostExample struct {
	t       *testing.T
	root    string
	cmd     *exec.Cmd
	done    chan error
	initErr string
	ready   string
	bashEnv string
}

// newLocalhostExample prepares role's entrypoint.
func newLocalhostExample(t *testing.T, role string) *localhostExample {
	t.Helper()
	e := &localhostExample{t: t, root: t.TempDir(), done: make(chan error, 1)}
	// The image creates the platform directory, so it proves nothing about init.
	for _, dir := range []string{"tmp", "data/trusted-data/platform"} {
		require.NoError(t, os.MkdirAll(filepath.Join(e.root, dir), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(e.root, "platformd"), []byte(platformdStub), 0o755))

	repo := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(repo, "examples", "docker", "localhost", role, "entrypoint.sh"))
	require.NoError(t, err)
	text := strings.NewReplacer(
		"/usr/local/lib/wait-for.sh", filepath.Join(repo, "build", "docker", "devcontainer", "wait-for.sh"),
		"/usr/local/bin/platformd", filepath.Join(e.root, "platformd"),
		"/opt/trusted-platform", filepath.Join(e.root, "data"),
		"/tmp/", filepath.Join(e.root, "tmp")+"/",
	).Replace(string(script))
	require.NoError(t, os.WriteFile(filepath.Join(e.root, "entrypoint.sh"), []byte(text), 0o755))
	return e
}

func (e *localhostExample) marker() string {
	return filepath.Join(e.root, "data", "trusted-data", ".initialized")
}

// outputFile holds what the entrypoint and its platformd print.
func (e *localhostExample) outputFile() string {
	return filepath.Join(e.root, "output.log")
}

// readerLog holds what lateReader records.
func (e *localhostExample) readerLog() string {
	return filepath.Join(e.root, "reader.log")
}

// pipeFDsLog holds the descriptors of the pipe that platformd started with.
func (e *localhostExample) pipeFDsLog() string {
	return filepath.Join(e.root, "pipe-fds.log")
}

// requireNoPipeHandedOver checks that platformd had the pipe as its standard
// output and standard error, which shows that the stub sees it, and under no
// other descriptor.
func (e *localhostExample) requireNoPipeHandedOver() {
	e.t.Helper()
	data, err := os.ReadFile(e.pipeFDsLog())
	require.NoError(e.t, err)
	require.Equal(e.t, []string{"1", "2"}, strings.Fields(string(data)), "the descriptors of platformd that name the pipe")
}

// start runs the entrypoint in its own process group, which the test ends.
func (e *localhostExample) start() {
	e.t.Helper()
	self, err := os.Executable()
	require.NoError(e.t, err)
	e.cmd = exec.Command("bash", filepath.Join(e.root, "entrypoint.sh"))
	e.cmd.Env = append(os.Environ(), "TPM_SIMULATOR=false", "INIT_FAILURE="+e.initErr, "INIT_READY="+e.ready,
		"PATH="+filepath.Join(e.root, "bin")+":"+os.Getenv("PATH"), "STUB_LOG="+filepath.Join(e.root, "calls.log"),
		"BASH_ENV="+e.bashEnv, "INIT_PIPE="+filepath.Join(e.root, "tmp", "init.pipe"), "READER_LOG="+e.readerLog(),
		"PIPE_FDS_LOG="+e.pipeFDsLog(), "MARK_INPUT_BIN="+self)
	output, err := os.Create(e.outputFile())
	require.NoError(e.t, err)
	defer func() { _ = output.Close() }()
	e.cmd.Stdout, e.cmd.Stderr = output, output
	e.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(e.t, e.cmd.Start())
	e.t.Cleanup(func() { _ = syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL) })
	go func() { e.done <- e.cmd.Wait() }()
}

func (e *localhostExample) calls() []string {
	data, _ := os.ReadFile(filepath.Join(e.root, "calls.log"))
	return strings.Fields(strings.ReplaceAll(string(data), "serve --enable-mtls", "serve"))
}

func (e *localhostExample) waitCalls(want ...string) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return len(e.calls()) >= len(want) }, 10*time.Second, 20*time.Millisecond)
	require.Equal(e.t, want, e.calls())
}

// waitExit returns the entrypoint's exit status.
func (e *localhostExample) waitExit() int {
	e.t.Helper()
	select {
	case <-e.done:
		return e.cmd.ProcessState.ExitCode()
	case <-time.After(10 * time.Second):
		e.t.Fatal("the entrypoint did not end")
		return -1
	}
}

// TestLocalhostExampleStopReachesPlatformd pins that the container's stop
// signal, which goes to the entrypoint alone, stops platformd on the first and
// on later starts.
// lateReaderRecord runs a first start that fails before the process that copies
// platformd's output has started. It checks that the entrypoint ends with
// platformd's status and message, and returns what lateReader recorded.
func (e *localhostExample) lateReaderRecord() string {
	e.t.Helper()
	e.initErr = "FATAL: App initialization failed: the TPM is in lockout"
	e.bashEnv = filepath.Join(e.root, "late-reader.sh")
	require.NoError(e.t, os.WriteFile(e.bashEnv, []byte(lateReader), 0o644))
	e.start()
	require.Equal(e.t, 3, e.waitExit())
	require.NoFileExists(e.t, e.marker())
	output, err := os.ReadFile(e.outputFile())
	require.NoError(e.t, err)
	require.Contains(e.t, string(output), e.initErr)
	record, err := os.ReadFile(e.readerLog())
	require.NoError(e.t, err, "no background shell was held")
	return string(record)
}

func TestLocalhostExampleStopReachesPlatformd(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		for start, call := range map[string]string{"first": "init", "later": "serve"} {
			t.Run(role+" "+start, func(t *testing.T) {
				e := newLocalhostExample(t, role)
				if start == "later" {
					require.NoError(t, os.WriteFile(e.marker(), nil, 0o644))
				}
				e.start()
				e.waitCalls(call)
				require.NoError(t, e.cmd.Process.Signal(syscall.SIGTERM))
				require.Equal(t, 0, e.waitExit())
				require.Equal(t, []string{call, "stopped"}, e.calls())
				if start == "first" {
					e.requireNoPipeHandedOver()
					require.NoFileExists(t, e.marker(), "platformd did not say it is ready")
				}
			})
		}
	}
}

// TestLocalhostExampleEarlyStopEndsTheFirstStart pins that a stop signal that
// comes before platformd has a process ID still stops it.
func TestLocalhostExampleEarlyStopEndsTheFirstStart(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			e := newLocalhostExample(t, role)
			bin := filepath.Join(e.root, "bin")
			require.NoError(t, os.Mkdir(bin, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(bin, "mkfifo"), []byte(signalingMkfifo), 0o755))
			e.start()
			e.waitExit()
			require.NotContains(t, e.calls(), "serve")
			require.NoFileExists(t, e.marker())
		})
	}
}

// TestLocalhostExampleMarksAReadyPlatform pins that a first start counts as
// done once its platformd says it is ready, without waiting for it to stop.
func TestLocalhostExampleMarksAReadyPlatform(t *testing.T) {
	serve, err := os.ReadFile(filepath.Join(repoRoot(t), "pkg", "daemon", "commands", "serve.go"))
	require.NoError(t, err)
	require.Contains(t, string(serve), `cmd.Println("`+platformdReady, "platformd no longer prints what the entrypoints wait for")

	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			e := newLocalhostExample(t, role)
			e.ready = platformdReady + " Press Ctrl+C to stop."
			e.start()
			require.Eventually(t, func() bool {
				_, err := os.Stat(e.marker())
				return err == nil
			}, 10*time.Second, 20*time.Millisecond)
			require.Equal(t, []string{"init"}, e.calls(), "platformd still serves")
			e.requireNoPipeHandedOver()
			require.NoError(t, e.cmd.Process.Signal(syscall.SIGTERM))
			require.Equal(t, 0, e.waitExit())
			require.FileExists(t, e.marker())
		})
	}
}

// TestLocalhostExampleFailedInitEndsTheContainer pins that a failed first start
// ends the container with platformd's status and is not marked as done.
func TestLocalhostExampleFailedInitEndsTheContainer(t *testing.T) {
	failures := map[string]string{
		"initialization": "FATAL: App initialization failed: the TPM is in lockout",
		"address in use": `Error: serve: webservice default: webserver: web service "default": HTTPS listener on :8443: listen tcp :8443: bind: address already in use`,
	}
	for _, role := range []string{"server", "client"} {
		for name, failure := range failures {
			t.Run(role+" "+name, func(t *testing.T) {
				e := newLocalhostExample(t, role)
				e.initErr = failure
				e.start()
				require.Equal(t, 3, e.waitExit())
				require.Equal(t, []string{"init"}, e.calls())
				e.requireNoPipeHandedOver()
				require.NoFileExists(t, e.marker())
			})
		}
	}
}

// TestLocalhostExampleLateReaderEndsTheContainer pins that the entrypoint ends,
// with platformd's status and message, when platformd fails before the process
// that copies its output has started.
func TestLocalhostExampleLateReaderEndsTheContainer(t *testing.T) {
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			record := newLocalhostExample(t, role).lateReaderRecord()
			require.Equal(t, lateReaderLog, record, "the reader was not late, or opens the pipe itself")
		})
	}
}

// TestLocalhostExampleLateReaderRecordShowsAReopenedPipe pins that the record
// of a late reader tells a reader that opens the pipe by its path from one that
// reads the descriptor the entrypoint opened, with all else unchanged. Without
// the test's hold on the entrypoint the open by path can wait for ever.
func TestLocalhostExampleLateReaderRecordShowsAReopenedPipe(t *testing.T) {
	const inherited = " <&4 3>&- 4<&- &\n"
	for _, role := range []string{"server", "client"} {
		t.Run(role, func(t *testing.T) {
			e := newLocalhostExample(t, role)
			entrypoint := filepath.Join(e.root, "entrypoint.sh")
			script, err := os.ReadFile(entrypoint)
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(string(script), inherited), "the redirections of the reader")
			reopened := " < " + filepath.Join(e.root, "tmp", "init.pipe") + " 3>&- 4<&- &\n"
			require.NoError(t, os.WriteFile(entrypoint, []byte(strings.Replace(string(script), inherited, reopened, 1)), 0o755))

			want := strings.Replace(lateReaderLog, readerSharesPipe, "", 1)
			require.NotEqual(t, lateReaderLog, want)
			require.Equal(t, want, e.lateReaderRecord())
		})
	}
}

// TestLocalhostExampleClientAcceptsAFailedEnrollment pins the one accepted
// failure: the message the ACME client gives when the server cannot validate
// the enrollment challenge.
func TestLocalhostExampleClientAcceptsAFailedEnrollment(t *testing.T) {
	e := newLocalhostExample(t, "client")
	e.initErr = "FATAL: App initialization failed: enrollment failed: authorization failed: acme: authorization error"
	e.start()
	e.waitCalls("init", "serve")
	require.FileExists(t, e.marker())
	require.NoError(t, e.cmd.Process.Signal(syscall.SIGTERM))
	require.Equal(t, 0, e.waitExit())
}
