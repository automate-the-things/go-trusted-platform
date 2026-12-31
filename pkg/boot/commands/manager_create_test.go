package commands

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	storageluks "github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

const testPCRBanks = "platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000001\nssrk-handle=0x81000002\n"

func validInitrdConfig(t *testing.T, mode platforminitrd.BootMode) *platforminitrd.Config {
	t.Helper()
	return &platforminitrd.Config{
		Mode:          mode,
		RootDevice:    "/dev/vda2",
		BootDevice:    t.TempDir(),
		XKMSPath:      t.TempDir(),
		PCRBanks:      []string{"sha256"},
		PCRSelection:  []uint{7},
		UnlockTimeout: 30,
		RetryCount:    3,
	}
}

// closeRecorder is an output that records whether it was closed.
type closeRecorder struct {
	bytes.Buffer
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestCreateManager_Seams(t *testing.T) {
	t.Run("the LUKS log output stays open, because it is the process's stdout", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		withFakeTPM(t)
		out := &closeRecorder{}
		setFlag[io.Writer](t, &luksLogOutput, out)

		_, err := CreateManager(context.Background(), logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeBoot), "/dev/fake-tpm")
		require.NoError(t, err)
		assert.False(t, out.closed)
	})

	t.Run("the pcr-banks file configures the TPM and the manager is built", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		tpm, params := withFakeTPM(t)

		manager, err := CreateManager(context.Background(), logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeBoot), "/dev/fake-tpm")
		require.NoError(t, err)
		require.NotNil(t, manager)
		require.NotNil(t, *params)
		cfg := (*params).Config
		assert.Equal(t, "/dev/fake-tpm", cfg.Device)
		assert.Equal(t, uint(23), cfg.PlatformPCR)
		assert.Equal(t, uint32(0x81000001), cfg.PlatformSRK.SRKHandle)
		assert.False(t, cfg.UseSimulator)
		assert.Empty(t, cfg.FileIntegrity)
		assert.Zero(t, tpm.closed)
	})

	t.Run("a platform config file is the fallback to the pcr-banks file", func(t *testing.T) {
		dir := withHostSeams(t)
		fallback := filepath.Join(dir, "fallback.yaml")
		writeTestFile(t, fallback, "tpm:\n  platform-pcr: 16\n")
		setFlag(t, &tpmConfigPaths, []string{filepath.Join(dir, "missing.yaml"), fallback})
		_, params := withFakeTPM(t)

		manager, err := CreateManager(context.Background(), logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeBoot), "/dev/fake-tpm")
		require.NoError(t, err)
		require.NotNil(t, manager)
		assert.Equal(t, uint(16), (*params).Config.PlatformPCR)
	})

	t.Run("a TPM that does not open fails the manager", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		manager, err := CreateManager(ctx, logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeBoot), "/dev/fake-tpm")
		assert.Nil(t, manager)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "TPM initialization canceled", wrapped.Msg)
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("an xkms path that cannot hold a store closes the TPM", func(t *testing.T) {
		dir := withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		tpm, _ := withFakeTPM(t)
		blocker := filepath.Join(dir, "blocker")
		writeTestFile(t, blocker, "a file, not a directory")
		config := validInitrdConfig(t, platforminitrd.ModeBoot)
		config.XKMSPath = filepath.Join(blocker, "xkms")

		manager, err := CreateManager(context.Background(), logging.DefaultLogger(), config, "/dev/fake-tpm")
		assert.Nil(t, manager)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to create file storage backend", wrapped.Msg)
		assert.Equal(t, 1, tpm.closed)
	})

	t.Run("an invalid initrd config closes the TPM", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		tpm, _ := withFakeTPM(t)
		config := validInitrdConfig(t, platforminitrd.ModeBoot)
		config.RootDevice = ""

		manager, err := CreateManager(context.Background(), logging.DefaultLogger(), config, "/dev/fake-tpm")
		assert.Nil(t, manager)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "failed to create initrd manager", wrapped.Msg)
		assert.Equal(t, 1, tpm.closed)
	})
}

// failingTPM makes every TPM open fail at once and counts the opens.
func failingTPM(t *testing.T) *int {
	t.Helper()
	calls := 0
	setFlag(t, &tpmOpenDelay, 0)
	setFlag(t, &newTPM2, func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
		calls++
		return nil, &seamError{op: "open TPM"}
	})
	return &calls
}

// fakeFIDO2 is the FIDO2 handler a recovery without a TPM still opens.
type fakeFIDO2 struct{ fido2.Handler }

func (fakeFIDO2) Close() error { return nil }

func TestCreateManager_FailedTPM(t *testing.T) {
	t.Run("boot fails", func(t *testing.T) {
		withHostSeams(t)
		writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
		calls := failingTPM(t)

		manager, err := CreateManager(context.Background(), logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeBoot), "/dev/fake-tpm")
		assert.Nil(t, manager)
		var cause *seamError
		require.ErrorAs(t, err, &cause)
		assert.Equal(t, tpmOpenAttempts, *calls)
	})

	t.Run("a canceled recovery stops", func(t *testing.T) {
		withHostSeams(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		manager, err := CreateManager(ctx, logging.DefaultLogger(), validInitrdConfig(t, platforminitrd.ModeRecovery), "/dev/fake-tpm")
		assert.Nil(t, manager)
		assert.Error(t, err)
	})

	for name, configured := range map[string]bool{
		"recovery reaches its unlock methods when the TPM does not open":  true,
		"recovery reaches its unlock methods without a TPM configuration": false,
	} {
		t.Run(name, func(t *testing.T) {
			withHostSeams(t)
			calls := failingTPM(t)
			wantCalls := 0
			if configured {
				writeTestFile(t, pcrBanksConfigPath, testPCRBanks)
				wantCalls = tpmOpenAttempts
			}
			setFlag(t, &newBootFIDO2Handler, func() (fido2.Handler, error) { return fakeFIDO2{}, nil })
			config := validInitrdConfig(t, platforminitrd.ModeRecovery)
			config.FallbackMethods = []storageluks.UnlockMethod{storageluks.UnlockFIDO2, storageluks.UnlockPassword}

			manager, err := CreateManager(context.Background(), logging.DefaultLogger(), config, "/dev/fake-tpm")
			require.NoError(t, err)
			assert.Equal(t, wantCalls, *calls)

			// Recovery starts: the menu opens, and its exit is chosen.
			stdin := filepath.Join(t.TempDir(), "stdin")
			writeTestFile(t, stdin, "0\n")
			in, err := os.Open(stdin)
			require.NoError(t, err)
			defer in.Close()
			setFlag(t, &os.Stdin, in)
			require.NoError(t, manager.InteractiveRecovery(context.Background()))
			require.NoError(t, manager.Close())
		})
	}
}
