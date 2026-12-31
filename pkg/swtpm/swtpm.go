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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// unixSocketPathMax is the maximum length for Unix socket paths.
// Linux uses 108 bytes including null terminator, but we use 104 for safety margin.
const unixSocketPathMax = 104

// Config holds the configuration for a software TPM instance
type Config struct {
	StateDir   string   // TPM state directory
	SocketPath string   // Socket path for QEMU connection
	PCRBanks   []string // PCR banks (e.g., ["sha256"])
	LogLevel   int      // Log level (default: 20)
	Debug      bool     // Enable debug mode
	QEMUMode   bool     // Use --ctrl socket for QEMU (default: false uses --server for go-tpm)
}

// SWTPM represents a software TPM instance
type SWTPM struct {
	config       *Config
	logger       *logging.Logger
	tools        tools
	cmd          *exec.Cmd
	mu           sync.RWMutex
	pid          int
	tempStateDir string      // Temp directory for state files when using Docker volumes
	logFile      string      // Path to swtpm log file for error reporting
	exited       atomic.Bool // Set to true when process exits
	exitErr      error       // Error from process exit
	exitMu       sync.RWMutex
	exitCh       chan struct{} // Closed when the process exits

	// configuredSocketPath is the socket path the caller configured, kept
	// while a temp-directory run replaces config.SocketPath so Stop can
	// restore it and the next Start relocates afresh.
	configuredSocketPath string
}

// tools reaches the swtpm host binaries.
// Overridable seam for tests; defaults to hostTools.
type tools struct {
	// lookPath reports where the named binary is installed.
	lookPath func(file string) (string, error)

	// runSetup runs swtpm_setup with args, writing its output to stdout
	// and stderr.
	runSetup func(ctx context.Context, args []string, stdout, stderr io.Writer) error
}

// hostTools finds and runs the swtpm binaries on PATH.
var hostTools = tools{
	lookPath: exec.LookPath,
	runSetup: runSWTPMSetup,
}

// runSWTPMSetup runs the swtpm_setup binary.
func runSWTPMSetup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "swtpm_setup", args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// stopGracePeriod is how long Stop waits after SIGTERM before it kills
// swtpm. A variable so tests can shorten it.
var stopGracePeriod = 5 * time.Second

// NewSWTPM creates a new software TPM instance
func NewSWTPM(config *Config, logger *logging.Logger) (*SWTPM, error) {
	return newSWTPM(config, logger, hostTools)
}

// newSWTPM builds an SWTPM that reaches the swtpm binaries through tools.
func newSWTPM(config *Config, logger *logging.Logger, tools tools) (*SWTPM, error) {
	if config == nil {
		return nil, ErrInvalidConfig
	}

	if config.StateDir == "" {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: "StateDir is required"}}
	}

	// swtpm_setup and swtpm get absolute paths: the setup directory sits
	// beside the state directory, and a relative one would reach them as a
	// relative --tpmstate.
	stateDir, err := filepath.Abs(config.StateDir)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: fmt.Sprintf("StateDir %q: %v", config.StateDir, err)}}
	}
	config.StateDir = stateDir

	if config.SocketPath == "" {
		config.SocketPath = filepath.Join(config.StateDir, "swtpm.sock")
	} else if socketPath, err := filepath.Abs(config.SocketPath); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: fmt.Sprintf("SocketPath %q: %v", config.SocketPath, err)}}
	} else {
		config.SocketPath = socketPath
	}

	if len(config.PCRBanks) == 0 {
		config.PCRBanks = []string{"sha256"}
	}

	if config.LogLevel == 0 {
		config.LogLevel = 20
	}

	if logger == nil {
		logger = logging.DefaultLogger()
	}

	// Check if swtpm is installed
	if _, err := tools.lookPath("swtpm"); err != nil {
		return nil, ErrSWTPMNotInstalled
	}

	if _, err := tools.lookPath("swtpm_setup"); err != nil {
		return nil, ErrSWTPMNotInstalled
	}

	return &SWTPM{
		config: config,
		logger: logger,
		tools:  tools,
	}, nil
}

// ErrSocketPathTooLong reports a swtpm socket path at or past the Unix
// socket path limit even in the short run directory.
var ErrSocketPathTooLong = errors.New("swtpm socket path too long")

// ErrNotOwned reports a path whose mode would be changed but which this
// process does not own (or which is a symbolic link): it is refused, never
// chmod-ed.
var ErrNotOwned = errors.New("path not owned by this process")

// SocketPathTooLongError is returned by Start when the socket path stays at
// or past the Unix limit in the short run directory. It matches
// ErrSocketPathTooLong.
type SocketPathTooLongError struct {
	Path  string
	Limit int
}

func (e *SocketPathTooLongError) Error() string {
	return fmt.Sprintf("swtpm socket path %s is %d bytes, at or past the Unix socket path limit of %d bytes", e.Path, len(e.Path), e.Limit)
}

// Is matches ErrSocketPathTooLong.
func (e *SocketPathTooLongError) Is(target error) bool { return target == ErrSocketPathTooLong }

// runDirPrefix and runSocketName are kept short: the run directory exists
// only to bring the socket path under the Unix limit.
const (
	runDirPrefix  = ".s"
	runSocketName = "s.sock"
)

// runDirProbe is the longest name os.MkdirTemp gives a run directory with
// runDirPrefix (a uint32 suffix of at most 10 digits).
const runDirProbe = runDirPrefix + "4294967295"

// makeRunDir creates the short 0700 run directory in the bundles root (the
// state directory's grandparent), refusing with SocketPathTooLongError when
// the socket in it would still reach the Unix limit.
func (s *SWTPM) makeRunDir() (string, error) {
	runRoot := filepath.Dir(filepath.Dir(s.config.StateDir))
	if probe := filepath.Join(runRoot, runDirProbe, runSocketName); len(probe) >= unixSocketPathMax {
		return "", &SocketPathTooLongError{Path: probe, Limit: unixSocketPathMax}
	}
	runDir, err := os.MkdirTemp(runRoot, runDirPrefix)
	if err != nil {
		return "", &WrappedError{Msg: "failed to create run directory", Err: err}
	}
	if err := chmodOwned(runDir, 0o700); err != nil {
		_ = os.RemoveAll(runDir)
		return "", &WrappedError{Msg: "failed to protect run directory", Err: err}
	}
	return runDir, nil
}

// restoreRunDir removes the run directory, if one is in use, and restores
// the configured socket path so the next Start relocates afresh.
func (s *SWTPM) restoreRunDir() {
	if s.tempStateDir == "" {
		return
	}
	if err := os.RemoveAll(s.tempStateDir); err != nil {
		s.logger.Warnf("Failed to remove run directory: %v", err)
	}
	s.tempStateDir = ""
	s.config.SocketPath = s.configuredSocketPath
}

// chmodOwned sets mode on path, refusing a symbolic link or a path this
// process does not own.
func chmodOwned(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &WrappedError{Msg: fmt.Sprintf("refusing to change the mode of symbolic link %s", path), Err: ErrNotOwned}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return &WrappedError{Msg: fmt.Sprintf("refusing to change the mode of %s: owned by uid %d", path, st.Uid), Err: ErrNotOwned}
	}
	if info.Mode().Perm() == mode {
		return nil
	}
	return os.Chmod(path, mode)
}

// ensurePrivateDir creates dir 0700, and brings an existing directory this
// process owns to 0700.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return chmodOwned(dir, 0o700)
}

// writePrivateFile writes data to path 0600, narrowing an existing file
// this process owns first.
func writePrivateFile(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		if err := chmodOwned(path, 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}

// touchPrivateFile creates path 0600 if it is missing, and narrows an
// existing file this process owns to 0600, keeping its content.
func touchPrivateFile(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return chmodOwned(path, 0o600)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return chmodOwned(path, 0o600)
}

// copyStateFiles copies the regular files of src whose names keep accepts
// into dst, each 0600.
func copyStateFiles(src, dst string, keep func(name string) bool) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return &WrappedError{Msg: "failed to read state directory", Err: err}
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !keep(entry.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			return &WrappedError{Msg: fmt.Sprintf("failed to read state file %s", entry.Name()), Err: err}
		}
		if err := writePrivateFile(filepath.Join(dst, entry.Name()), data); err != nil {
			return &WrappedError{Msg: fmt.Sprintf("failed to write state file %s", entry.Name()), Err: err}
		}
	}
	return nil
}

// createSetupLog creates the 0600 file swtpm_setup and the swtpm it starts
// log to. It holds no TPM state and is made in the system temp directory, not
// beside the state: a host policy that refuses swtpm the state directory would
// refuse a log there too, and hide the reason. The log only explains a
// failure, so when it cannot be created the setup runs without it.
func (s *SWTPM) createSetupLog() string {
	f, err := os.CreateTemp("", "swtpm-setup-*.log")
	if err != nil {
		s.logger.Warnf("Running swtpm_setup without a log file: %v", err)
		return ""
	}
	if err := f.Close(); err != nil {
		s.logger.Warnf("Failed to close swtpm_setup log file: %v", err)
	}
	return f.Name()
}

// readSetupLog returns what was logged to path, or why it cannot be read.
func (s *SWTPM) readSetupLog(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("unreadable: %v", err)
	}
	return strings.TrimSpace(string(data))
}

// removeSetupLog removes the log file createSetupLog made.
func (s *SWTPM) removeSetupLog(path string) {
	if err := os.Remove(path); err != nil {
		s.logger.Warnf("Failed to remove swtpm_setup log file: %v", err)
	}
}

// Initialize initializes the TPM state using swtpm_setup
func (s *SWTPM) Initialize(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.logger.Infof("Initializing swtpm state directory: %s", s.config.StateDir)

	// The state directory holds the TPM state: owner only.
	if err := ensurePrivateDir(s.config.StateDir); err != nil {
		return &SentinelCauseError{Sentinel: ErrInitFailed, Cause: &MessageError{Msg: fmt.Sprintf("failed to create state directory: %v", err)}}
	}

	// swtpm_setup internally starts swtpm which creates socket files.
	// Docker volume mounts may not support certain operations required for socket creation.
	// Workaround: run swtpm_setup in a private directory beside the state
	// directory (inside the bundle, never the system temp directory) and
	// copy the state files.
	tempDir, err := os.MkdirTemp(filepath.Dir(s.config.StateDir), ".swtpm-init-")
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrInitFailed, Cause: &MessageError{Msg: fmt.Sprintf("failed to create setup directory: %v", err)}}
	}
	defer func() {
		if removeErr := os.RemoveAll(tempDir); removeErr != nil {
			s.logger.Warn("failed to remove setup directory", "error", removeErr)
		}
	}()
	if err := chmodOwned(tempDir, 0o700); err != nil {
		return &SentinelCauseError{Sentinel: ErrInitFailed, Cause: &MessageError{Msg: fmt.Sprintf("failed to protect setup directory: %v", err)}}
	}

	// Build swtpm_setup command with the setup directory
	args := []string{
		"--tpm2",
		"--tpmstate", tempDir,
		"--pcr-banks", strings.Join(s.config.PCRBanks, ","),
		"--overwrite",
	}

	// Capture stderr for error reporting
	var stderr bytes.Buffer
	var stdout io.Writer
	var stderrOut io.Writer = &stderr
	if s.config.Debug {
		stdout = os.Stdout
		stderrOut = io.MultiWriter(os.Stderr, &stderr)
	}

	// Without a log file swtpm_setup drops what the swtpm it starts logs,
	// and a failure says only that swtpm exited.
	setupLog := s.createSetupLog()
	if setupLog != "" {
		defer s.removeSetupLog(setupLog)
		args = append(args, "--logfile", setupLog)
	}

	s.logger.Debugf("Running: swtpm_setup %s", strings.Join(args, " "))

	setupErr := s.tools.runSetup(ctx, args, stdout, stderrOut)
	logged := s.readSetupLog(setupLog)
	if s.config.Debug && logged != "" {
		// swtpm_setup sends its own messages to the log file, too.
		s.logger.Debugf("swtpm_setup log: %s", logged)
	}
	if setupErr != nil {
		return &SentinelCauseError{Sentinel: ErrInitFailed, Cause: &MessageError{Msg: fmt.Sprintf("swtpm_setup failed: %v (stderr: %s; swtpm log: %s)", setupErr, strings.TrimSpace(stderr.String()), logged)}}
	}

	// Copy state files from the setup directory to the state directory, 0600
	if err := copyStateFiles(tempDir, s.config.StateDir, func(string) bool { return true }); err != nil {
		return &SentinelCauseError{Sentinel: ErrInitFailed, Cause: &MessageError{Msg: err.Error()}}
	}

	s.logger.Info("swtpm initialization completed successfully")
	return nil
}

// Start starts the swtpm daemon. A running daemon is refused with
// ErrAlreadyRunning. After a daemon that ended by itself, Start first does the
// clean-up Stop would have done, and returns its error rather than start on an
// older state.
func (s *SWTPM) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ended := s.cmd != nil && s.cmd.Process != nil
	if ended && !s.exited.Load() {
		return ErrAlreadyRunning
	}
	if err := ctx.Err(); err != nil {
		return &WrappedError{Msg: "swtpm start cancelled", Err: err}
	}
	if ended {
		if err := s.cleanUpEnded(); err != nil {
			return err
		}
	}

	s.logger.Info("Starting swtpm daemon")

	// Reset exit state
	s.exited.Store(false)
	s.exitMu.Lock()
	s.exitErr = nil
	s.exitMu.Unlock()

	// Verify state directory exists
	if _, err := os.Stat(s.config.StateDir); os.IsNotExist(err) {
		return &MessageError{Msg: fmt.Sprintf("state directory does not exist: %s", s.config.StateDir)}
	}

	// A Unix socket path has a hard length limit. When the configured
	// socket path reaches it, swtpm runs from a short private run
	// directory in the bundles root (the state directory's grandparent)
	// holding a copy of the state, which Stop copies back. Nothing is ever
	// moved to the system temp directory: a path still too long there is
	// refused.
	stateDir := s.config.StateDir
	socketPath := s.config.SocketPath
	if len(socketPath) >= unixSocketPathMax {
		runDir, err := s.makeRunDir()
		if err != nil {
			return err
		}
		runSocket := filepath.Join(runDir, runSocketName)
		if err := copyStateFiles(s.config.StateDir, runDir, func(string) bool { return true }); err != nil {
			if removeErr := os.RemoveAll(runDir); removeErr != nil {
				s.logger.Warnf("Failed to remove run directory: %v", removeErr)
			}
			return err
		}
		s.tempStateDir = runDir
		s.configuredSocketPath = s.config.SocketPath
		s.config.SocketPath = runSocket
		stateDir = runDir
		socketPath = runSocket
		s.logger.Debugf("Using run directory: %s (socket: %s)", runDir, runSocket)
	}

	// Build swtpm socket command
	// NOTE: We do NOT use --daemon flag because:
	// 1. With --daemon, swtpm forks and the parent exits, leaving a zombie process
	// 2. The child process gets a new PID that we don't track
	// 3. This causes "broken pipe" errors when QEMU tries to use the TPM
	// Instead, we run swtpm in foreground and let Go manage it as a background process
	//
	// Socket type selection:
	// - QEMUMode=true: Use --ctrl (control channel) which QEMU's tpmdev emulator expects
	// - QEMUMode=false: Use --server (data channel) for direct go-tpm communication
	//
	// NOTE: Do NOT use the "disconnect" option - it causes swtpm to close connections
	// before the client can read responses. linuxudstpm works correctly when the CLIENT
	// closes connections after each command (the server doesn't need to force disconnect).
	socketType := "--server"
	if s.config.QEMUMode {
		socketType = "--ctrl"
		s.logger.Debug("Using QEMU mode (--ctrl socket)")
	}
	args := []string{
		"socket",
		"--tpmstate", fmt.Sprintf("dir=%s", stateDir),
		socketType, fmt.Sprintf("type=unixio,path=%s", socketPath),
		"--tpm2",
		"--flags", "not-need-init",
		"--log", fmt.Sprintf("level=%d", s.config.LogLevel),
	}

	// The log sits beside the socket. Create it 0600 first so swtpm,
	// which appends to an existing file, cannot widen it.
	logFile := filepath.Join(filepath.Dir(socketPath), "swtpm.log")
	if err := touchPrivateFile(logFile); err != nil {
		s.restoreRunDir()
		return &WrappedError{Msg: "failed to create swtpm log file", Err: err}
	}
	args = append(args, "--log", fmt.Sprintf("file=%s", logFile))
	s.logFile = logFile

	// The daemon outlives the start context: a vTPM started by an API request
	// must keep running after the request returns. Stop owns its lifetime.
	cmd := exec.Command("swtpm", args...)

	// Set process group to allow clean shutdown
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	if s.config.Debug {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}

	s.logger.Debugf("Running: swtpm %s", strings.Join(args, " "))

	if err := cmd.Start(); err != nil {
		s.restoreRunDir()
		return &WrappedError{Msg: "failed to start swtpm", Err: err}
	}

	s.cmd = cmd
	s.pid = cmd.Process.Pid

	s.watchExit(cmd)

	s.logger.Infof("swtpm daemon started with PID %d", s.pid)

	return nil
}

// watchExit waits for cmd in a goroutine and records its exit status. The
// exited flag and exitCh report process death at once, without polling with
// signal 0 (which doesn't work well for zombies).
func (s *SWTPM) watchExit(cmd *exec.Cmd) {
	exitCh := make(chan struct{})
	s.exitCh = exitCh
	go func() {
		err := cmd.Wait()
		s.exitMu.Lock()
		s.exitErr = err
		s.exitMu.Unlock()
		s.exited.Store(true)
		close(exitCh)
	}()
}

// Stop stops the swtpm daemon and cleans up after it, also when the daemon has
// ended by itself. It returns ErrNotRunning when there is nothing to stop or to
// clean up. When the state cannot be copied back from the run directory, Stop
// returns the error and keeps that directory; the next Stop or Start tries
// again.
func (s *SWTPM) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cmd == nil || s.cmd.Process == nil {
		return ErrNotRunning
	}

	s.logger.Infof("Stopping swtpm daemon (PID %d)", s.pid)

	if !s.exited.Load() {
		if err := s.terminate(); err != nil {
			return err
		}
	}
	if err := s.cleanUpEnded(); err != nil {
		return err
	}

	s.logger.Info("swtpm daemon stopped successfully")
	return nil
}

// terminate ends the daemon with SIGTERM, or with SIGKILL once the grace period
// is over, and returns when it has exited. A daemon that ends before a signal
// reaches it has exited too.
func (s *SWTPM) terminate() error {
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		s.logger.Warnf("Failed to send SIGTERM to swtpm: %v", err)
		// Try SIGKILL as fallback
		if killErr := s.cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return &WrappedError{Msg: "failed to kill swtpm process", Err: killErr}
		}
	}

	timeout := time.NewTimer(stopGracePeriod)
	defer timeout.Stop()

	select {
	case <-s.exitCh:
	case <-timeout.C:
		s.logger.Warn("swtpm did not exit in time, forcing kill")
		if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return &WrappedError{Msg: "failed to force kill swtpm", Err: err}
		}
		<-s.exitCh
	}
	return nil
}

// cleanUpEnded cleans up after a daemon that has exited: it copies the state
// back from the run directory, if one is in use, removes that directory and
// forgets the process. When the copy fails it changes nothing else, because the
// run directory then holds the only copy of the newest state.
func (s *SWTPM) cleanUpEnded() error {
	s.exitMu.RLock()
	exitErr := s.exitErr
	s.exitMu.RUnlock()
	if exitErr != nil {
		s.logger.Debugf("swtpm exited with error: %v", exitErr)
	}

	if s.tempStateDir != "" {
		// TPM state files only, not the socket or the log.
		s.logger.Debugf("Copying state files back from run directory: %s -> %s", s.tempStateDir, s.config.StateDir)
		if err := copyStateFiles(s.tempStateDir, s.config.StateDir, func(name string) bool {
			return strings.HasPrefix(name, "tpm2-") || strings.HasPrefix(name, ".lock")
		}); err != nil {
			return &WrappedError{Msg: fmt.Sprintf("failed to copy the TPM state back from %s, which is kept", s.tempStateDir), Err: err}
		}
		s.restoreRunDir()
	}

	s.cmd = nil
	s.pid = 0
	return nil
}

// IsRunning checks if swtpm is running
func (s *SWTPM) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.cmd == nil || s.cmd.Process == nil {
		return false
	}

	// Use the exited flag which is set by the wait goroutine
	return !s.exited.Load()
}

// soAcceptCon is the kernel's __SO_ACCEPTCON, the flag /proc/net/unix shows
// on a socket that listens.
const soAcceptCon = 1 << 16

// socketListens reports whether a Unix socket bound to path listens in the
// network namespace of process pid.
func socketListens(pid int, path string) (bool, error) {
	table, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/unix", pid))
	if err != nil {
		return false, &WrappedError{Msg: "failed to read the state of the swtpm socket", Err: err}
	}
	return listensOn(string(table), path), nil
}

// listensOn reports whether table, the text of /proc/net/unix, shows a
// listening socket bound to the absolute path.
func listensOn(table, path string) bool {
	for line := range strings.Lines(table) {
		// Num RefCount Protocol Flags Type St Inode Path. The path is the
		// rest of the line: it may contain spaces.
		fields := strings.Fields(line)
		if len(fields) < 8 || !strings.HasPrefix(fields[7], "/") {
			continue
		}
		start := strings.Index(line, "/")
		if start < 0 {
			continue
		}
		if strings.TrimSuffix(line[start:], "\n") != path {
			continue
		}
		if flags, err := strconv.ParseUint(fields[3], 16, 32); err == nil && flags&soAcceptCon != 0 {
			return true
		}
	}
	return false
}

// WaitForSocket waits until swtpm accepts connections on its socket, and
// makes the socket owner-only.
//
// swtpm creates the socket file with bind and accepts connections only after
// the listen that follows, so the file alone does not make it ready. The
// listening state is read from the kernel and not tried with a connection:
// swtpm serves one client at a time and acts on a client that disconnects (it
// ends when it runs with --terminate).
func (s *SWTPM) WaitForSocket(timeout time.Duration) error {
	s.logger.Debugf("Waiting for swtpm socket to be ready: %s", s.config.SocketPath)

	// Use a ticker for polling with channel-based synchronization
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	// Create deadline timer
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	// notReady is what the wait still lacks; the timeout error reports it.
	notReady := "socket file not ready"

	for {
		select {
		case <-deadline.C:
			// On timeout, check if swtpm log file has useful error information
			errMsg := fmt.Sprintf("%s after %v", notReady, timeout)
			if s.logFile != "" {
				if logContent, err := os.ReadFile(s.logFile); err == nil && len(logContent) > 0 {
					// Truncate log to last 500 bytes for error message
					logStr := string(logContent)
					if len(logStr) > 500 {
						logStr = "..." + logStr[len(logStr)-500:]
					}
					errMsg = fmt.Sprintf("%s; swtpm log: %s", errMsg, strings.TrimSpace(logStr))
				}
			}
			return &SentinelCauseError{Sentinel: ErrSocketNotReady, Cause: &MessageError{Msg: errMsg}}

		case <-ticker.C:
			// Check if socket file exists
			fi, err := os.Stat(s.config.SocketPath)
			if err != nil {
				// Socket doesn't exist yet, check if process died early
				if !s.IsRunning() {
					// Process died, read log for error details
					errMsg := "swtpm process exited before socket was created"
					if s.logFile != "" {
						if logContent, err := os.ReadFile(s.logFile); err == nil && len(logContent) > 0 {
							logStr := string(logContent)
							if len(logStr) > 500 {
								logStr = "..." + logStr[len(logStr)-500:]
							}
							errMsg = fmt.Sprintf("%s; swtpm log: %s", errMsg, strings.TrimSpace(logStr))
						}
					}
					return &SentinelCauseError{Sentinel: ErrSocketNotReady, Cause: &MessageError{Msg: errMsg}}
				}
				// Process still running, continue polling
				continue
			}

			// Verify it's actually a socket
			if fi.Mode()&os.ModeSocket == 0 {
				return &SentinelCauseError{Sentinel: ErrSocketNotReady, Cause: &MessageError{Msg: fmt.Sprintf("%s is not a socket", s.config.SocketPath)}}
			}

			// Verify swtpm process is still running
			if !s.IsRunning() {
				return &SentinelCauseError{Sentinel: ErrSocketNotReady, Cause: &MessageError{Msg: "swtpm process died"}}
			}

			// The socket reaches the TPM: owner only.
			if err := chmodOwned(s.config.SocketPath, 0o600); err != nil {
				return &SentinelCauseError{Sentinel: ErrSocketNotReady, Cause: &MessageError{Msg: fmt.Sprintf("failed to protect socket: %v", err)}}
			}

			// A bound socket refuses connections until swtpm listens on it
			listens, err := socketListens(s.PID(), s.config.SocketPath)
			if err != nil {
				notReady = err.Error()
				continue
			}
			if !listens {
				notReady = "socket does not accept connections"
				continue
			}

			s.logger.Info("swtpm socket is ready")
			return nil
		}
	}
}

// SendStartup sends the TPM2_Startup command to initialize the TPM.
// This MUST be called after the swtpm daemon is started and before any
// other TPM commands are sent. Unlike physical TPMs which are started
// during system boot, swtpm requires an explicit Startup command.
func (s *SWTPM) SendStartup() error {
	s.logger.Debug("Sending TPM2_Startup command to swtpm")

	// Open connection to swtpm socket
	t, err := linuxudstpm.Open(s.config.SocketPath)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrStartupFailed, Cause: &MessageError{Msg: fmt.Sprintf("failed to open swtpm socket: %v", err)}}
	}
	defer func() { _ = t.Close() }()

	// Send TPM2_Startup(TPM_SU_CLEAR)
	_, err = tpm2.Startup{
		StartupType: tpm2.TPMSUClear,
	}.Execute(t)
	if err != nil {
		// Check if TPM is already initialized (not an error)
		if tpmErr, ok := err.(tpm2.TPMRC); ok {
			if uint32(tpmErr) == 0x100 { // TPM_RC_INITIALIZE - already started
				s.logger.Debug("TPM already initialized")
				return nil
			}
		}
		return &SentinelCauseError{Sentinel: ErrStartupFailed, Cause: &MessageError{Msg: fmt.Sprintf("TPM2_Startup failed: %v", err)}}
	}

	s.logger.Info("TPM2_Startup completed successfully")

	return nil
}

// StopExisting stops any existing swtpm processes for the given state directory
func StopExisting(stateDir string) error {
	// Find processes using the state directory
	cmd := exec.Command("pkill", "-f", fmt.Sprintf("swtpm.*%s", stateDir))
	if err := cmd.Run(); err != nil {
		// pkill returns non-zero if no processes are found, which is not an error
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() == 1 {
				// No processes found, this is expected
				return nil
			}
		}
		return &WrappedError{Msg: "failed to stop existing swtpm processes", Err: err}
	}

	// Wait for processes to terminate using channel-based synchronization
	// instead of time.Sleep
	done := make(chan struct{})
	go func() {
		// Poll for process termination
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		deadline := time.NewTimer(500 * time.Millisecond)
		defer deadline.Stop()

		for {
			select {
			case <-deadline.C:
				close(done)
				return
			case <-ticker.C:
				// Check if any swtpm processes still exist
				checkCmd := exec.Command("pgrep", "-f", fmt.Sprintf("swtpm.*%s", stateDir))
				if err := checkCmd.Run(); err != nil {
					// pgrep returns non-zero when no processes found
					close(done)
					return
				}
			}
		}
	}()

	<-done
	return nil
}

// SocketPath returns the path to the swtpm socket
func (s *SWTPM) SocketPath() string {
	return s.config.SocketPath
}

// IsInitialized checks if the TPM state directory contains existing state.
// This can be used to skip initialization on subsequent boots to preserve
// PCR values and sealed data.
func (s *SWTPM) IsInitialized() bool {
	// Check for the presence of tpm2-00.permall which is created by swtpm_setup
	stateFile := filepath.Join(s.config.StateDir, "tpm2-00.permall")
	_, err := os.Stat(stateFile)
	return err == nil
}

// StateDir returns the state directory path
func (s *SWTPM) StateDir() string {
	return s.config.StateDir
}

// PID returns the process ID of the running swtpm daemon
func (s *SWTPM) PID() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pid
}
