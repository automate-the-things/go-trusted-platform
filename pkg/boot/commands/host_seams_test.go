package commands

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/require"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// The helpers in this file swap the package's host seams, so no test that
// uses them runs in parallel.

// seamError is the typed error a fake host call returns.
type seamError struct{ op string }

func (e *seamError) Error() string { return e.op + " failed" }

// withHostSeams points every host path at a fresh temporary directory and
// every host call at a fake that fails, so a test only reaches the host
// through the seams it sets itself.
func withHostSeams(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setFlag(t, &installerMountPoint, filepath.Join(dir, "installer"))
	setFlag(t, &rootConfigPath, filepath.Join(dir, "root-config.yaml"))
	setFlag(t, &bootLogPath, filepath.Join(dir, "boot.log"))
	setFlag(t, &pcrBanksConfigPath, filepath.Join(dir, "pcr-banks"))
	setFlag(t, &tpmConfigPaths, []string{filepath.Join(dir, "platformd.yaml")})
	setFlag(t, &platformLogDir, filepath.Join(dir, "log"))
	// The LUKS logger's lines stay out of the test's stdout.
	setFlag[io.Writer](t, &luksLogOutput, &bytes.Buffer{})
	setFlag(t, &setupLoopDevice, func(string) (string, error) { return "", &seamError{op: "losetup"} })
	setFlag(t, &newTPM2, func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
		return nil, &seamError{op: "open TPM"}
	})
	return dir
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// fakeTPM is the TPM the newTPM2 seam opens; only Close is reached.
type fakeTPM struct {
	xkmssdk.TrustedPlatformModule
	closed int
}

func (f *fakeTPM) Close() error {
	f.closed++
	return nil
}

// withFakeTPM opens a fakeTPM through the seam and records the params.
func withFakeTPM(t *testing.T) (*fakeTPM, **xkmssdk.TPMParams) {
	t.Helper()
	tpm := &fakeTPM{}
	var params *xkmssdk.TPMParams
	setFlag(t, &newTPM2, func(p *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
		params = p
		return tpm, nil
	})
	return tpm, &params
}

// fakeManager is the platform manager the createManager seam returns.
type fakeManager struct {
	initErr, bootErr, recoveryErr, interactiveErr error
	unlockedWith                                  string
	booted, recovered, interactive, closed        int
}

func (f *fakeManager) Initialize(context.Context) error { return f.initErr }

func (f *fakeManager) DetectMode(context.Context) (platforminitrd.BootMode, error) {
	return platforminitrd.ModeBoot, nil
}

func (f *fakeManager) Install(context.Context, []byte) error { return nil }

func (f *fakeManager) Boot(context.Context) error {
	f.booted++
	return f.bootErr
}

func (f *fakeManager) UnlockedWith() string { return f.unlockedWith }

func (f *fakeManager) Recovery(context.Context) error {
	f.recovered++
	return f.recoveryErr
}

func (f *fakeManager) InteractiveRecovery(context.Context) error {
	f.interactive++
	return f.interactiveErr
}

func (f *fakeManager) RegisterStrategy(platforminitrd.UnlockStrategy) {}
func (f *fakeManager) UnlockVolumes(context.Context) error            { return nil }

func (f *fakeManager) Close() error {
	f.closed++
	return nil
}

// withFakeManager makes createManager return m (or createErr) and records
// the config it was given.
func withFakeManager(t *testing.T, m *fakeManager, createErr error) **platforminitrd.Config {
	t.Helper()
	var got *platforminitrd.Config
	setFlag(t, &createManager, func(_ context.Context, _ *logging.Logger, config *platforminitrd.Config, _ string) (platforminitrd.Manager, error) {
		got = config
		if createErr != nil {
			return nil, createErr
		}
		return m, nil
	})
	return &got
}
