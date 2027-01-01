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

package swtpm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errFakeSetup is the failure fakeTools reports for swtpm_setup.
var errFakeSetup = &MessageError{Msg: "fake swtpm_setup failure"}

// fakeTools stands in for the swtpm binaries. Its swtpm_setup writes the
// state file the real one leaves in --tpmstate.
type fakeTools struct {
	missing   map[string]bool
	setupErr  error
	setupArgs []string
	setupRuns int
}

func (f *fakeTools) tools() tools {
	return tools{lookPath: f.lookPath, runSetup: f.runSetup}
}

func (f *fakeTools) lookPath(file string) (string, error) {
	if f.missing[file] {
		return "", exec.ErrNotFound
	}
	return "/usr/bin/" + file, nil
}

func (f *fakeTools) runSetup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f.setupRuns++
	f.setupArgs = args
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.setupErr != nil {
		if _, err := io.WriteString(stderr, "fake setup stderr"); err != nil {
			return err
		}
		return f.setupErr
	}
	stateDir := args[slices.Index(args, "--tpmstate")+1]
	return os.WriteFile(filepath.Join(stateDir, "tpm2-00.permall"), []byte("tpm state"), 0600)
}

// newFakeSWTPM builds an SWTPM whose binaries are fake.
func newFakeSWTPM(t *testing.T, config *Config, fake *fakeTools) *SWTPM {
	t.Helper()
	s, err := newSWTPM(config, logging.DefaultLogger(), fake.tools())
	require.NoError(t, err)
	return s
}

// TestNewSWTPM tests the creation of a new SWTPM instance
func TestNewSWTPM(t *testing.T) {
	testCases := []struct {
		name        string
		config      *Config
		expectError error
	}{
		{
			name:        "nil config",
			config:      nil,
			expectError: ErrInvalidConfig,
		},
		{
			name: "empty state directory",
			config: &Config{
				StateDir: "",
			},
			expectError: ErrInvalidConfig,
		},
		{
			name: "valid config with defaults",
			config: &Config{
				StateDir: "/tmp/test-swtpm",
			},
			expectError: nil,
		},
		{
			name: "valid config with custom settings",
			config: &Config{
				StateDir:   "/tmp/test-swtpm",
				SocketPath: "/tmp/test-swtpm/custom.sock",
				PCRBanks:   []string{"sha256", "sha384"},
				LogLevel:   10,
				Debug:      true,
			},
			expectError: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeTools{}
			swtpm, err := newSWTPM(tc.config, logging.DefaultLogger(), fake.tools())

			if tc.expectError != nil {
				assert.ErrorIs(t, err, tc.expectError)
				assert.Nil(t, swtpm)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, swtpm)
			assert.Equal(t, tc.config.StateDir, swtpm.config.StateDir)
			assert.Zero(t, fake.setupRuns, "construction must not run swtpm_setup")
		})
	}
}

// TestNewSWTPM_Defaults verifies the defaults applied to an empty config
// and that explicit settings are kept.
func TestNewSWTPM_Defaults(t *testing.T) {
	stateDir := t.TempDir()
	defaulted := newFakeSWTPM(t, &Config{StateDir: stateDir}, &fakeTools{})
	assert.Equal(t, filepath.Join(stateDir, "swtpm.sock"), defaulted.config.SocketPath)
	assert.Equal(t, []string{"sha256"}, defaulted.config.PCRBanks)
	assert.Equal(t, 20, defaulted.config.LogLevel)

	custom := newFakeSWTPM(t, &Config{
		StateDir:   "/tmp/test-swtpm",
		SocketPath: "/tmp/test-swtpm/custom.sock",
		PCRBanks:   []string{"sha256", "sha384"},
		LogLevel:   10,
	}, &fakeTools{})
	assert.Equal(t, "/tmp/test-swtpm/custom.sock", custom.config.SocketPath)
	assert.Equal(t, []string{"sha256", "sha384"}, custom.config.PCRBanks)
	assert.Equal(t, 10, custom.config.LogLevel)
}

// TestNewSWTPM_ToolMissing verifies that either missing binary is reported
// as not installed.
func TestNewSWTPM_ToolMissing(t *testing.T) {
	for _, binary := range []string{"swtpm", "swtpm_setup"} {
		t.Run(binary, func(t *testing.T) {
			fake := &fakeTools{missing: map[string]bool{binary: true}}
			swtpm, err := newSWTPM(&Config{StateDir: t.TempDir()}, nil, fake.tools())
			assert.ErrorIs(t, err, ErrSWTPMNotInstalled)
			assert.Nil(t, swtpm)
		})
	}
}

// TestSWTPMNotInstalled verifies that NewSWTPM looks the binaries up on PATH.
func TestSWTPMNotInstalled(t *testing.T) {
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty"))

	swtpm, err := NewSWTPM(&Config{StateDir: t.TempDir()}, logging.DefaultLogger())

	assert.ErrorIs(t, err, ErrSWTPMNotInstalled)
	assert.Nil(t, swtpm)
}

// TestInitialize verifies that swtpm_setup runs in a scratch directory and
// its state files are copied into StateDir.
func TestInitialize(t *testing.T) {
	for _, debug := range []bool{false, true} {
		t.Run(map[bool]string{false: "quiet", true: "debug"}[debug], func(t *testing.T) {
			stateDir := filepath.Join(t.TempDir(), "state")
			fake := &fakeTools{}
			swtpm := newFakeSWTPM(t, &Config{
				StateDir: stateDir,
				PCRBanks: []string{"sha256", "sha384", "sha512"},
				Debug:    debug,
			}, fake)

			require.NoError(t, swtpm.Initialize(context.Background()))

			require.Equal(t, 1, fake.setupRuns)
			tpmState := fake.setupArgs[slices.Index(fake.setupArgs, "--tpmstate")+1]
			assert.NotEqual(t, stateDir, tpmState, "swtpm_setup must run in a scratch directory")
			assert.NoDirExists(t, tpmState, "the scratch directory must be removed")
			setupLog := fake.setupArgs[slices.Index(fake.setupArgs, "--logfile")+1]
			assert.Equal(t, []string{
				"--tpm2",
				"--tpmstate", tpmState,
				"--pcr-banks", "sha256,sha384,sha512",
				"--overwrite",
				"--logfile", setupLog,
			}, fake.setupArgs)
			assert.NoFileExists(t, setupLog, "the setup log must be removed")

			data, err := os.ReadFile(filepath.Join(stateDir, "tpm2-00.permall"))
			require.NoError(t, err)
			assert.Equal(t, "tpm state", string(data))
			info, err := os.Stat(filepath.Join(stateDir, "tpm2-00.permall"))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
		})
	}
}

// TestInitialize_RelativeStateDirIsAbsolute verifies that a relative state
// directory ("work/server/tpm") reaches
// swtpm_setup and swtpm as an absolute path, as the system temp directory
// path did before the setup directory moved beside the state directory.
func TestInitialize_RelativeStateDirIsAbsolute(t *testing.T) {
	t.Chdir(t.TempDir())
	fake := &fakeTools{}
	swtpm := newFakeSWTPM(t, &Config{StateDir: filepath.Join("work", "server", "tpm")}, fake)

	wd, err := os.Getwd()
	require.NoError(t, err)
	wantState := filepath.Join(wd, "work", "server", "tpm")
	assert.Equal(t, wantState, swtpm.StateDir())
	assert.Equal(t, filepath.Join(wantState, "swtpm.sock"), swtpm.SocketPath())

	require.NoError(t, swtpm.Initialize(context.Background()))
	tpmState := fake.setupArgs[slices.Index(fake.setupArgs, "--tpmstate")+1]
	assert.True(t, filepath.IsAbs(tpmState), "swtpm_setup got a relative --tpmstate %q", tpmState)
	assert.Equal(t, filepath.Dir(wantState), filepath.Dir(tpmState))
	assert.FileExists(t, filepath.Join(wantState, "tpm2-00.permall"))
}

// TestNewSWTPM_RelativeSocketPathIsAbsolute verifies that a relative socket
// path is made absolute too.
func TestNewSWTPM_RelativeSocketPathIsAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	swtpm := newFakeSWTPM(t, &Config{StateDir: filepath.Join(dir, "tpm"), SocketPath: "s.sock"}, &fakeTools{})
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(wd, "s.sock"), swtpm.SocketPath())
}

// TestInitializeSetupFails verifies that a failed swtpm_setup is reported
// with its stderr and leaves no state behind.
func TestInitializeSetupFails(t *testing.T) {
	stateDir := t.TempDir()
	swtpm := newFakeSWTPM(t, &Config{StateDir: stateDir}, &fakeTools{setupErr: errFakeSetup})

	err := swtpm.Initialize(context.Background())

	require.ErrorIs(t, err, ErrInitFailed)
	assert.Contains(t, err.Error(), errFakeSetup.Error())
	assert.Contains(t, err.Error(), "fake setup stderr")
	assert.False(t, swtpm.IsInitialized())
}

// TestInitializeSetupFails_ReportsSWTPMLog runs a swtpm_setup that fails like
// the real one: its stderr says only that swtpm exited, and the reason is in
// the --logfile it hands to swtpm. The error must carry the reason, and the
// log must sit in the system temp directory (not beside the state, which a
// host policy may refuse swtpm) and be removed.
func TestInitializeSetupFails_ReportsSWTPMLog(t *testing.T) {
	const reason = "SWTPM_NVRAM_Lock_Dir: Could not open lockfile: Permission denied"
	binDir := t.TempDir()
	script := `#!/bin/sh
while [ $# -gt 0 ]; do
  [ "$1" = --logfile ] && log="$2"
  shift
done
[ -n "$log" ] && echo "` + reason + `" >> "$log"
echo "/usr/bin/swtpm exit with status 256: " >&2
exit 1
`
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "swtpm_setup"), []byte(script), 0o755))
	t.Setenv("PATH", binDir)

	for _, debug := range []bool{false, true} {
		t.Run(map[bool]string{false: "quiet", true: "debug"}[debug], func(t *testing.T) {
			var setupLog string
			host := tools{
				lookPath: (&fakeTools{}).lookPath,
				runSetup: func(ctx context.Context, args []string, stdout, stderr io.Writer) error {
					if i := slices.Index(args, "--logfile"); i >= 0 {
						setupLog = args[i+1]
						info, err := os.Stat(setupLog)
						require.NoError(t, err)
						assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
					}
					return runSWTPMSetup(ctx, args, stdout, stderr)
				},
			}
			s, err := newSWTPM(&Config{StateDir: filepath.Join(t.TempDir(), "tpm"), Debug: debug}, logging.DefaultLogger(), host)
			require.NoError(t, err)
			watch := watchTempDir(t)

			err = s.Initialize(context.Background())

			require.ErrorIs(t, err, ErrInitFailed)
			assert.Contains(t, err.Error(), reason)
			assert.Contains(t, err.Error(), "swtpm exit with status 256")
			assert.Equal(t, watch, filepath.Dir(setupLog))
			assertEmptyDir(t, watch)
		})
	}
}

// TestInitialize_WithoutSetupLog verifies that a system temp directory that
// cannot hold the log does not stop the setup.
func TestInitialize_WithoutSetupLog(t *testing.T) {
	fake := &fakeTools{}
	s := newFakeSWTPM(t, &Config{StateDir: filepath.Join(t.TempDir(), "tpm")}, fake)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))

	require.NoError(t, s.Initialize(context.Background()))

	assert.NotContains(t, fake.setupArgs, "--logfile")
	assert.True(t, s.IsInitialized())
}

// TestInitializeSetupFails_LogUnreadable verifies that a log that is gone
// when the setup fails is reported beside the setup's own error.
func TestInitializeSetupFails_LogUnreadable(t *testing.T) {
	host := tools{
		lookPath: (&fakeTools{}).lookPath,
		runSetup: func(_ context.Context, args []string, _, _ io.Writer) error {
			require.NoError(t, os.Remove(args[slices.Index(args, "--logfile")+1]))
			return errFakeSetup
		},
	}
	s, err := newSWTPM(&Config{StateDir: filepath.Join(t.TempDir(), "tpm")}, logging.DefaultLogger(), host)
	require.NoError(t, err)

	err = s.Initialize(context.Background())

	require.ErrorIs(t, err, ErrInitFailed)
	assert.Contains(t, err.Error(), errFakeSetup.Error())
	assert.Contains(t, err.Error(), "swtpm log: unreadable")
}

// TestInitializeWithContext verifies that the caller's context reaches
// swtpm_setup, so a cancelled context fails initialization.
func TestInitializeWithContext(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: t.TempDir()}, &fakeTools{})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := swtpm.Initialize(ctx)
	assert.ErrorIs(t, err, ErrInitFailed)
	assert.False(t, swtpm.IsInitialized())
}

// TestInitializeError verifies that a state directory that cannot be
// created fails before swtpm_setup runs.
func TestInitializeError(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(parent, []byte("not a directory"), 0600))
	fake := &fakeTools{}
	swtpm := newFakeSWTPM(t, &Config{StateDir: filepath.Join(parent, "state")}, fake)

	err := swtpm.Initialize(context.Background())

	assert.ErrorIs(t, err, ErrInitFailed)
	assert.Zero(t, fake.setupRuns)
}

// TestIsInitialized verifies that the permanent state file marks the TPM
// as initialized.
func TestIsInitialized(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: t.TempDir()}, &fakeTools{})

	assert.False(t, swtpm.IsInitialized())
	require.NoError(t, swtpm.Initialize(context.Background()))
	assert.True(t, swtpm.IsInitialized())
}

// TestIsInitializedNoStateDir verifies a missing state directory reads as
// uninitialized.
func TestIsInitializedNoStateDir(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: filepath.Join(t.TempDir(), "missing")}, &fakeTools{})

	assert.False(t, swtpm.IsInitialized())
}

// TestAccessors tests the accessor methods
func TestAccessors(t *testing.T) {
	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "test.sock")

	swtpm := newFakeSWTPM(t, &Config{
		StateDir:   tempDir,
		SocketPath: socketPath,
	}, &fakeTools{})

	assert.Equal(t, tempDir, swtpm.StateDir())
	assert.Equal(t, socketPath, swtpm.SocketPath())
	assert.Equal(t, 0, swtpm.PID())
	assert.False(t, swtpm.IsRunning())
}

// TestNilLogger verifies a nil logger falls back to the default logger.
func TestNilLogger(t *testing.T) {
	fake := &fakeTools{}
	swtpm, err := newSWTPM(&Config{StateDir: t.TempDir()}, nil, fake.tools())

	require.NoError(t, err)
	assert.NotNil(t, swtpm.logger)
}

// TestStopNotRunning tests stopping when not running
func TestStopNotRunning(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: t.TempDir()}, &fakeTools{})

	assert.ErrorIs(t, swtpm.Stop(), ErrNotRunning)
}

// TestStartWithoutInitialize verifies Start refuses a missing state
// directory before launching anything.
func TestStartWithoutInitialize(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: filepath.Join(t.TempDir(), "missing")}, &fakeTools{})

	err := swtpm.Start(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "state directory does not exist")
	assert.False(t, swtpm.IsRunning())
}

// TestSendStartupNotRunning verifies TPM2_Startup fails without a socket.
func TestSendStartupNotRunning(t *testing.T) {
	swtpm := newFakeSWTPM(t, &Config{StateDir: t.TempDir()}, &fakeTools{})

	assert.ErrorIs(t, swtpm.SendStartup(), ErrStartupFailed)
}

// TestWaitForSocketNoProcess verifies the wait ends as soon as it sees no
// swtpm process behind a missing socket.
func TestWaitForSocketNoProcess(t *testing.T) {
	tempDir := t.TempDir()
	swtpm := newFakeSWTPM(t, &Config{
		StateDir:   tempDir,
		SocketPath: filepath.Join(tempDir, "nonexistent.sock"),
	}, &fakeTools{})

	err := swtpm.WaitForSocket(time.Minute)

	require.ErrorIs(t, err, ErrSocketNotReady)
	assert.Contains(t, err.Error(), "exited before socket was created")
}

// TestWaitForSocketNonSocketFile verifies a regular file at the socket path
// is rejected.
func TestWaitForSocketNonSocketFile(t *testing.T) {
	tempDir := t.TempDir()
	socketPath := filepath.Join(tempDir, "fake.sock")
	require.NoError(t, os.WriteFile(socketPath, []byte("not a socket"), 0644))

	swtpm := newFakeSWTPM(t, &Config{
		StateDir:   tempDir,
		SocketPath: socketPath,
	}, &fakeTools{})

	err := swtpm.WaitForSocket(time.Minute)
	require.ErrorIs(t, err, ErrSocketNotReady)
	assert.Contains(t, err.Error(), "not a socket")
}

// TestStopExisting verifies StopExisting succeeds when no swtpm uses the
// state directory.
func TestStopExisting(t *testing.T) {
	assert.NoError(t, StopExisting(t.TempDir()))
}

// swtpmLogTail is a log longer than the 500 bytes WaitForSocket quotes:
// only the trailing "b" run may appear in an error.
var swtpmLogTail = strings.Repeat("a", 100) + strings.Repeat("b", 500)

// listenUnix opens a Unix socket at path for the length of the test.
func listenUnix(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})
}

// writeSWTPMLog writes swtpmLogTail to a log file and points s at it.
func writeSWTPMLog(t *testing.T, s *SWTPM) {
	t.Helper()
	s.logFile = filepath.Join(t.TempDir(), "swtpm.log")
	require.NoError(t, os.WriteFile(s.logFile, []byte(swtpmLogTail), 0o600))
}

func TestRunSWTPMSetup_PassesArgsAndOutput(t *testing.T) {
	binDir := t.TempDir()
	script := "#!/bin/sh\necho out-$1\necho err-$2 >&2\nexit 3\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "swtpm_setup"), []byte(script), 0o755))
	t.Setenv("PATH", binDir)

	var stdout, stderr bytes.Buffer
	err := runSWTPMSetup(context.Background(), []string{"--tpm2", "--overwrite"}, &stdout, &stderr)

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 3, exitErr.ExitCode())
	assert.Equal(t, "out---tpm2\n", stdout.String())
	assert.Equal(t, "err---overwrite\n", stderr.String())
}

func TestRunSWTPMSetup_Errors(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name string
		ctx  context.Context
		want error
	}{
		{name: "binary missing", ctx: context.Background(), want: exec.ErrNotFound},
		{name: "context cancelled", ctx: cancelled, want: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binDir := t.TempDir()
			if tt.want != exec.ErrNotFound {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, "swtpm_setup"), []byte("#!/bin/sh\nexit 0\n"), 0o755))
			}
			t.Setenv("PATH", binDir)

			err := runSWTPMSetup(tt.ctx, nil, nil, nil)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestWaitForSocket_ReadyWhenSocketListensAndProcessRuns(t *testing.T) {
	s := startStandIn(t, "echo ready; exec cat")
	t.Cleanup(func() { require.NoError(t, s.Stop()) })
	s.config.SocketPath = filepath.Join(s.config.StateDir, "s.sock")
	listenUnix(t, s.config.SocketPath)

	assert.NoError(t, s.WaitForSocket(time.Minute))
}

func TestWaitForSocket_Failures(t *testing.T) {
	tests := []struct {
		name    string
		running bool
		socket  bool
		log     bool
		timeout bool
		want    string
	}{
		{name: "socket without process", socket: true, want: "swtpm process died"},
		{name: "process exited with log", log: true, want: "exited before socket was created; swtpm log: ..." + strings.Repeat("b", 500)},
		{name: "timeout with log", running: true, log: true, timeout: true, want: "socket file not ready after 1ns; swtpm log: ..." + strings.Repeat("b", 500)},
		{name: "timeout without log", running: true, timeout: true, want: "socket file not ready after 1ns"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &SWTPM{config: &Config{StateDir: t.TempDir()}, logger: logging.DefaultLogger()}
			if tt.running {
				s = startStandIn(t, "echo ready; exec cat")
				t.Cleanup(func() { require.NoError(t, s.Stop()) })
			}
			s.config.SocketPath = filepath.Join(s.config.StateDir, "s.sock")
			if tt.socket {
				listenUnix(t, s.config.SocketPath)
			}
			if tt.log {
				writeSWTPMLog(t, s)
			}
			timeout := time.Minute
			if tt.timeout {
				timeout = time.Nanosecond
			}

			err := s.WaitForSocket(timeout)

			require.ErrorIs(t, err, ErrSocketNotReady)
			assert.True(t, strings.HasSuffix(err.Error(), tt.want), "error %q must end with %q", err.Error(), tt.want)
			assert.NotContains(t, err.Error(), "ab", "the log is quoted from its last 500 bytes")
		})
	}
}

func TestStart_SocketTypeFollowsQEMUMode(t *testing.T) {
	tests := []struct {
		name       string
		qemuMode   bool
		longSocket bool
		want       string
	}{
		{name: "data channel", qemuMode: false, want: "--server type=unixio,path="},
		{name: "control channel", qemuMode: true, want: "--ctrl type=unixio,path="},
		{name: "control channel on a socket path that takes the short run directory", qemuMode: true, longSocket: true, want: "--ctrl type=unixio,path="},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args")
			fakeSWTPMScriptOnPath(t, "#!/bin/sh\necho \"$@\" > "+argsFile+"\n")
			stateDir := t.TempDir()
			socketName := "s.sock"
			if tt.longSocket {
				socketName = strings.Repeat("s", unixSocketPathMax) + ".sock"
			}
			socketPath := filepath.Join(t.TempDir(), socketName)
			s := &SWTPM{
				config: &Config{StateDir: stateDir, SocketPath: socketPath, QEMUMode: tt.qemuMode, Debug: true, LogLevel: 5},
				logger: logging.DefaultLogger(),
			}

			require.NoError(t, s.Start(context.Background()))
			// The path Start handed to swtpm: the configured one, or the
			// temp-directory fallback when the host's temp path is long.
			effective := s.SocketPath()
			<-s.exitCh
			require.NoError(t, s.Stop(), "Stop must accept a daemon that already exited")

			if tt.longSocket {
				assert.NotEqual(t, socketPath, effective)
				// The run directory sits in the bundles root (the state
				// directory's grandparent), never a system temp fallback.
				assert.Equal(t, filepath.Dir(filepath.Dir(stateDir)), filepath.Dir(filepath.Dir(effective)))
				assert.True(t, strings.HasPrefix(filepath.Base(filepath.Dir(effective)), runDirPrefix))
				assert.Equal(t, runSocketName, filepath.Base(effective))
				assert.Equal(t, socketPath, s.SocketPath(), "Stop restores the configured socket path")
			}

			args, err := os.ReadFile(argsFile)
			require.NoError(t, err)
			assert.Contains(t, string(args), tt.want+effective)
			assert.Contains(t, string(args), "--tpmstate dir=")
			assert.Contains(t, string(args), "--log level=5")
			assert.Contains(t, string(args), "--log file="+filepath.Join(filepath.Dir(effective), "swtpm.log"))
		})
	}
}

func TestStart_StateRoundTripsThroughTempDir(t *testing.T) {
	fakeSWTPMOnPath(t)
	stateDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "tpm2-00.permall"), []byte("initial"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(stateDir, "nested"), 0o700))
	configured := filepath.Join(t.TempDir(), strings.Repeat("s", unixSocketPathMax), "swtpm.sock")
	s := &SWTPM{config: &Config{StateDir: stateDir, SocketPath: configured}, logger: logging.DefaultLogger()}

	require.NoError(t, s.Start(context.Background()))
	tempDir := filepath.Dir(s.SocketPath())

	copied := filepath.Join(tempDir, "tpm2-00.permall")
	data, err := os.ReadFile(copied)
	require.NoError(t, err)
	assert.Equal(t, "initial", string(data))
	info, err := os.Stat(copied)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "Start must keep the state file mode")
	assert.NoDirExists(t, filepath.Join(tempDir, "nested"), "Start copies files, not directories")

	// The daemon writes new state and a log beside it while it runs.
	require.NoError(t, os.WriteFile(copied, []byte("updated"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, "swtpm.log"), []byte("log"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(tempDir, "tpm2-dir"), 0o700))

	require.NoError(t, s.Stop())

	data, err = os.ReadFile(filepath.Join(stateDir, "tpm2-00.permall"))
	require.NoError(t, err)
	assert.Equal(t, "updated", string(data), "Stop must copy TPM state back")
	assert.NoFileExists(t, filepath.Join(stateDir, "swtpm.log"), "Stop must not copy the log back")
	assert.NoDirExists(t, filepath.Join(stateDir, "tpm2-dir"))
	assert.NoDirExists(t, tempDir)
}

func TestStart_Errors(t *testing.T) {
	t.Run("state directory missing", func(t *testing.T) {
		fakeSWTPMOnPath(t)
		missing := filepath.Join(t.TempDir(), "missing")
		s := &SWTPM{config: &Config{StateDir: missing, SocketPath: filepath.Join(t.TempDir(), "s.sock")}, logger: logging.DefaultLogger()}

		err := s.Start(context.Background())

		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Equal(t, "state directory does not exist: "+missing, msgErr.Msg)
		assert.False(t, s.IsRunning())
	})

	t.Run("swtpm binary missing", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		s := &SWTPM{config: &Config{StateDir: t.TempDir(), SocketPath: filepath.Join(t.TempDir(), "s.sock")}, logger: logging.DefaultLogger()}

		err := s.Start(context.Background())
		t.Cleanup(func() { require.NoError(t, os.RemoveAll(s.tempStateDir)) })

		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to start swtpm", wrapped.Msg)
		assert.True(t, errors.Is(err, exec.ErrNotFound))
		assert.Zero(t, s.PID())
		assert.False(t, s.IsRunning())
	})
}
