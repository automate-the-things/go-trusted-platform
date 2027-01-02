package commands

import (
	"context"
	"io/fs"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setFlag sets a package flag variable for one test and restores it after.
func setFlag[T any](t *testing.T, flag *T, value T) {
	t.Helper()
	previous := *flag
	*flag = value
	t.Cleanup(func() { *flag = previous })
}

// lookPath resolves a host utility the emergency-shell tests run as the
// "shell"; the tests need its absolute path because the code stats it.
func lookPath(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	require.NoError(t, err, "the %s utility is required by this test", name)
	return path
}

func TestHandleBootFailure(t *testing.T) {
	cause := &MessageError{Msg: "unlock failed"}

	t.Run("without emergency the failure is wrapped", func(t *testing.T) {
		err := handleBootFailure(context.Background(), cause, false)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "boot failed", wrapped.Msg)
		assert.ErrorIs(t, err, cause)
	})

	t.Run("with emergency the shell outcome is returned", func(t *testing.T) {
		setFlag(t, &bootEmergency, true)
		t.Setenv("SHELL", lookPath(t, "true"))
		assert.NoError(t, handleBootFailure(context.Background(), cause, bootEmergency))
	})
}

func TestLaunchEmergencyShell(t *testing.T) {
	tests := []struct {
		name    string
		shell   func(t *testing.T) string
		wantMsg string
		wantIs  error
	}{
		{
			name:  "a shell that exits cleanly returns nil",
			shell: func(t *testing.T) string { return lookPath(t, "true") },
		},
		{
			name:    "a shell that exits non-zero is a failure",
			shell:   func(t *testing.T) string { return lookPath(t, "false") },
			wantMsg: "emergency shell failed",
		},
		{
			name:    "a missing shell is not available",
			shell:   func(t *testing.T) string { return filepath.Join(t.TempDir(), "no-such-shell") },
			wantMsg: "emergency shell not available",
			wantIs:  fs.ErrNotExist,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SHELL", tt.shell(t))
			err := launchEmergencyShell(context.Background())
			if tt.wantMsg == "" {
				assert.NoError(t, err)
				return
			}
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, tt.wantMsg, wrapped.Msg)
			if tt.wantIs != nil {
				assert.ErrorIs(t, err, tt.wantIs)
			}
		})
	}
}

func TestTryMountInstaller_NoContainerIsNotFirstboot(t *testing.T) {
	loopDev, mounted := tryMountInstaller(t.TempDir())
	assert.False(t, mounted)
	assert.Empty(t, loopDev)
}

func TestLoadSealPCRsFromConfig_NoConfigIsTypedError(t *testing.T) {
	withHostSeams(t)

	pcrs, err := loadSealPCRsFromConfig(logging.DefaultLogger())
	assert.Nil(t, pcrs)
	var msgErr *MessageError
	require.ErrorAs(t, err, &msgErr)
	assert.Contains(t, msgErr.Msg, "seal-pcrs not found in config.yaml")
	assert.Contains(t, msgErr.Msg, installerMountPoint)
	assert.Contains(t, msgErr.Msg, rootConfigPath)
	assert.Contains(t, msgErr.Msg, "seal-pcrs: [7, 11]")
	assert.NotContains(t, msgErr.Msg, "[7, 9]")
}

func TestDefaultInstallerCloserWaitsTheLockInterval(t *testing.T) {
	closer := defaultInstallerCloser()
	require.NotNil(t, closer.unmount)
	require.NotNil(t, closer.lock)
	require.NotNil(t, closer.detach)
	require.NotNil(t, closer.sync)
	require.NotNil(t, closer.wait)

	start := time.Now()
	closer.wait()
	assert.GreaterOrEqual(t, time.Since(start), installerLockInterval)
}
