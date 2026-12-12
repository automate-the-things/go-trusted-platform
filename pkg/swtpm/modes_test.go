package swtpm

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wideModes walks root and lists every directory that is not 0700 and every
// file or socket that is not 0600. A vTPM bundle holds the TPM state, so no
// entry in it may be readable by group or others.
func wideModes(t *testing.T, root string) []string {
	t.Helper()
	var wide []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if got := info.Mode().Perm(); got != want {
			wide = append(wide, path+" "+strconv.FormatUint(uint64(got), 8))
		}
		return nil
	})
	require.NoError(t, err)
	return wide
}

// watchTempDir points os.TempDir() at a fresh empty directory and returns
// it, so a test can prove nothing was written to the system temp directory.
// Call it after every t.TempDir the test needs for its own files.
func watchTempDir(t *testing.T) string {
	t.Helper()
	watch := t.TempDir()
	t.Setenv("TMPDIR", watch)
	return watch
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be written under the system temp directory")
}

func TestWideModes_ReportsAWiderMode(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "state"), []byte("x"), 0o600))
	assert.Empty(t, wideModes(t, root))

	require.NoError(t, os.Chmod(filepath.Join(root, "state"), 0o644))
	assert.Len(t, wideModes(t, root), 1)

	require.NoError(t, os.Chmod(filepath.Join(root, "state"), 0o600))
	require.NoError(t, os.Chmod(root, 0o755))
	assert.Len(t, wideModes(t, root), 1)
}

// TestInitialize_BundleIsPrivate runs Initialize against a 0755 state
// directory with a swtpm_setup that writes 0644 files: the state directory
// comes back 0700, the state files 0600, and swtpm_setup ran inside the
// bundle, not under the system temp directory.
func TestInitialize_BundleIsPrivate(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "bundle")
	require.NoError(t, os.Mkdir(bundle, 0o700))
	stateDir := filepath.Join(bundle, "tpm")
	require.NoError(t, os.Mkdir(stateDir, 0o755))
	require.NoError(t, os.Chmod(stateDir, 0o755))
	watch := watchTempDir(t)

	var setupDir string
	s := &SWTPM{
		config: &Config{StateDir: stateDir, PCRBanks: []string{"sha256"}},
		logger: logging.DefaultLogger(),
		tools: tools{
			lookPath: func(string) (string, error) { return "/bin/true", nil },
			runSetup: func(_ context.Context, args []string, _, _ io.Writer) error {
				for i, a := range args {
					if a == "--tpmstate" {
						setupDir = args[i+1]
					}
				}
				return os.WriteFile(filepath.Join(setupDir, "tpm2-00.permall"), []byte("state"), 0o644)
			},
		},
	}

	require.NoError(t, s.Initialize(context.Background()))

	assert.True(t, strings.HasPrefix(setupDir, bundle+string(os.PathSeparator)),
		"swtpm_setup must run inside the bundle, ran in %s", setupDir)
	assert.Empty(t, wideModes(t, bundle))
	assertEmptyDir(t, watch)
	assert.True(t, s.IsInitialized())
}

// TestStart_RunDirUnderBundlesRoot starts swtpm with a socket path past the
// Unix limit: the short run directory is made under the bundles root, the
// state copied into it is 0600, nothing touches the system temp directory,
// and Stop copies the state back 0600.
func TestStart_RunDirUnderBundlesRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "b")
	bundle := filepath.Join(root, strings.Repeat("i", 60))
	stateDir := filepath.Join(bundle, "tpm")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, "tpm2-00.permall"), []byte("state"), 0o644))
	configured := filepath.Join(stateDir, "swtpm.sock")
	require.GreaterOrEqual(t, len(configured), unixSocketPathMax)
	fakeSWTPMOnPath(t)
	watch := watchTempDir(t)

	s := &SWTPM{
		config: &Config{StateDir: stateDir, SocketPath: configured},
		logger: logging.DefaultLogger(),
	}
	require.NoError(t, s.Start(context.Background()))

	sock := s.SocketPath()
	assert.Less(t, len(sock), unixSocketPathMax)
	assert.Equal(t, root, filepath.Dir(filepath.Dir(sock)), "the run directory must sit in the bundles root")
	runDir := filepath.Dir(sock)
	_, err := os.Stat(filepath.Join(runDir, "tpm2-00.permall"))
	require.NoError(t, err)
	assert.Empty(t, wideModes(t, runDir))
	assertEmptyDir(t, watch)

	require.NoError(t, s.Stop())
	_, err = os.Stat(runDir)
	assert.True(t, os.IsNotExist(err), "Stop removes the run directory")
	info, err := os.Stat(filepath.Join(stateDir, "tpm2-00.permall"))
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
	assertEmptyDir(t, watch)
}

// TestStart_StateOutsideTmpRunsInPlace proves a state directory outside the
// system temp directory with a short socket path runs in place: no copy of
// the TPM state is made anywhere.
func TestStart_StateOutsideTmpRunsInPlace(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "tpm")
	require.NoError(t, os.Mkdir(stateDir, 0o700))
	configured := filepath.Join(stateDir, "swtpm.sock")
	fakeSWTPMOnPath(t)
	watch := watchTempDir(t)

	s := &SWTPM{
		config: &Config{StateDir: stateDir, SocketPath: configured},
		logger: logging.DefaultLogger(),
	}
	require.NoError(t, s.Start(context.Background()))
	assert.Equal(t, configured, s.SocketPath())
	assertEmptyDir(t, watch)
	require.NoError(t, s.Stop())
}

// TestStart_SocketPathTooLongIsRefused proves a socket path that stays past
// the Unix limit even in the short run directory is refused with an error
// naming the limit, and nothing falls back to the system temp directory.
func TestStart_SocketPathTooLongIsRefused(t *testing.T) {
	root := filepath.Join(t.TempDir(), strings.Repeat("r", 120))
	stateDir := filepath.Join(root, "bundle", "tpm")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	fakeSWTPMOnPath(t)
	watch := watchTempDir(t)

	s := &SWTPM{
		config: &Config{StateDir: stateDir, SocketPath: filepath.Join(stateDir, "swtpm.sock")},
		logger: logging.DefaultLogger(),
	}
	err := s.Start(context.Background())
	require.Error(t, err)
	var tooLong *SocketPathTooLongError
	require.True(t, errors.As(err, &tooLong), "want *SocketPathTooLongError, got %T: %v", err, err)
	assert.Equal(t, unixSocketPathMax, tooLong.Limit)
	assert.True(t, errors.Is(err, ErrSocketPathTooLong))
	assert.Contains(t, err.Error(), strconv.Itoa(unixSocketPathMax))
	assert.False(t, s.IsRunning())
	assertEmptyDir(t, watch)

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "a refused start leaves no run directory behind")
}

// TestWaitForSocket_SocketIsPrivate proves a ready socket comes back 0600
// whatever mode swtpm created it with.
func TestWaitForSocket_SocketIsPrivate(t *testing.T) {
	s := startStandIn(t, "echo ready; exec cat")
	t.Cleanup(func() { require.NoError(t, s.Stop()) })
	s.config.SocketPath = filepath.Join(s.config.StateDir, "s.sock")
	listenUnix(t, s.config.SocketPath)
	require.NoError(t, os.Chmod(s.config.SocketPath, 0o777))

	require.NoError(t, s.WaitForSocket(time.Minute))
	info, err := os.Stat(s.config.SocketPath)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
}
