package commands

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

// fakeCloser counts the installer close calls; unmountErr fails both the
// normal and the lazy unmount.
type fakeCloser struct {
	unmountErr error
	unmounts   int
}

func (c *fakeCloser) ops() installerCloser {
	return installerCloser{
		unmount: func(string, int) error {
			c.unmounts++
			return c.unmountErr
		},
		lock:   func(string) error { return nil },
		detach: func(string) error { return nil },
		wait:   func() {},
		sync:   func() {},
	}
}

// withBootSeams sets the boot flags of a disk boot with every host seam
// pointed at the test.
func withBootSeams(t *testing.T) *fakeCloser {
	t.Helper()
	withHostSeams(t)
	setFlag(t, &bootDiskless, false)
	setFlag(t, &bootDevice, "/dev/vda2")
	setFlag(t, &bootMappingName, "root")
	setFlag(t, &bootEFIPath, t.TempDir())
	setFlag(t, &bootXKMSDir, t.TempDir())
	setFlag(t, &bootTPMPath, "/dev/fake-tpm")
	setFlag(t, &bootPCRs, []uint{7})
	setFlag(t, &bootEmergency, false)
	setFlag(t, &bootFallbackMode, false)
	closer := &fakeCloser{}
	setFlag(t, &newInstallerCloser, closer.ops)
	return closer
}

func withMountedInstaller(t *testing.T) {
	t.Helper()
	writeTestFile(t, filepath.Join(bootEFIPath, "tpm2", "installer.luks"), "container")
	withFakeMount(t, &fakeMount{})
}

func TestRunBoot_Seams(t *testing.T) {
	t.Run("a disk boot unlocks the root and leaves breadcrumbs", func(t *testing.T) {
		withBootSeams(t)
		m := &fakeManager{}
		config := withFakeManager(t, m, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, 1, m.booted)
		assert.Equal(t, 1, m.closed)
		require.NotNil(t, *config)
		assert.Equal(t, platforminitrd.ModeBoot, (*config).Mode)
		assert.Equal(t, []uint{7}, (*config).PCRSelection)
		assert.Empty(t, (*config).FallbackMethods)
		log, err := os.ReadFile(bootLogPath)
		require.NoError(t, err)
		assert.Contains(t, string(log), "step07: CreateManager")
	})

	t.Run("fallback mode configures every unlock method", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootFallbackMode, true)
		config := withFakeManager(t, &fakeManager{}, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Len(t, (*config).FallbackMethods, 4)
	})

	t.Run("the pcr-banks file selects the PCRs", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootPCRs, []uint(nil))
		writeTestFile(t, filepath.Join(bootEFIPath, "tpm2", "pcr-banks"), "seal-pcrs=0,7\n")
		config := withFakeManager(t, &fakeManager{}, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, []uint{0, 7}, (*config).PCRSelection)
	})

	t.Run("the platform config selects the PCRs without a pcr-banks file", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootPCRs, []uint(nil))
		writeTestFile(t, rootConfigPath, "seal-pcrs: [7, 9]\n")
		config := withFakeManager(t, &fakeManager{}, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, []uint{7, 9}, (*config).PCRSelection)
	})

	t.Run("no PCR source leaves an empty selection the config rejects", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootPCRs, []uint(nil))
		withFakeManager(t, &fakeManager{}, nil)

		err := runBoot(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "invalid configuration", wrapped.Msg)
	})

	t.Run("a missing device is a typed error", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootDevice, "")
		err := runBoot(context.Background())
		var msgErr *MessageError
		require.ErrorAs(t, err, &msgErr)
		assert.Equal(t, "--device flag is required", msgErr.Msg)
	})

	t.Run("an empty xkms dir is an invalid configuration", func(t *testing.T) {
		withBootSeams(t)
		setFlag(t, &bootXKMSDir, "")
		err := runBoot(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "invalid configuration", wrapped.Msg)
		assert.ErrorIs(t, err, platforminitrd.ErrInvalidConfig)
	})

	failures := []struct {
		name    string
		manager *fakeManager
		create  error
	}{
		{name: "a manager that cannot be created fails the boot", create: &seamError{op: "create manager"}},
		{name: "a platform that does not initialize fails the boot", manager: &fakeManager{initErr: &seamError{op: "initialize"}}},
		{name: "a failed unlock fails the boot", manager: &fakeManager{bootErr: &seamError{op: "boot"}}},
	}
	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			closer := withBootSeams(t)
			withMountedInstaller(t)
			withFakeManager(t, tt.manager, tt.create)

			err := runBoot(context.Background())
			var wrapped *WrappedError
			require.ErrorAs(t, err, &wrapped)
			assert.Equal(t, "boot failed", wrapped.Msg)
			var cause *seamError
			require.ErrorAs(t, err, &cause)
			assert.Equal(t, 1, closer.unmounts, "the deferred cleanup closes the installer once")
		})
	}

	t.Run("an installer left open on failure is a warning, not a second error", func(t *testing.T) {
		closer := withBootSeams(t)
		closer.unmountErr = &seamError{op: "unmount"}
		withMountedInstaller(t)
		withFakeManager(t, nil, &seamError{op: "create manager"})

		err := runBoot(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "boot failed", wrapped.Msg)
		assert.Equal(t, 2, closer.unmounts, "normal then lazy unmount")
	})

	t.Run("a non TPM-PCR unlock closes the installer and preserves it", func(t *testing.T) {
		closer := withBootSeams(t)
		withMountedInstaller(t)
		m := &fakeManager{unlockedWith: "fido2"}
		withFakeManager(t, m, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, 1, closer.unmounts, "closed once for the confirmation, not again on exit")
		assert.FileExists(t, filepath.Join(bootEFIPath, "tpm2", "installer.luks"))
		log, err := os.ReadFile(bootLogPath)
		require.NoError(t, err)
		assert.Contains(t, string(log), "installer.luks preserved")
	})

	t.Run("an installer that will not close skips the confirmation", func(t *testing.T) {
		closer := withBootSeams(t)
		closer.unmountErr = &seamError{op: "unmount"}
		withMountedInstaller(t)
		withFakeManager(t, &fakeManager{unlockedWith: "fido2"}, nil)

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, 2, closer.unmounts, "the deferred cleanup does not retry")
		log, err := os.ReadFile(bootLogPath)
		require.NoError(t, err)
		assert.Contains(t, string(log), "seal confirmation skipped")
	})

	t.Run("a diskless boot mounts the verified root", func(t *testing.T) {
		withBootSeams(t)
		withBootFlags(t, true, "", disklessTestArgs())
		var got platforminitrd.DisklessRootConfig
		setFlag(t, &mountDisklessRoot, func(_ context.Context, cfg platforminitrd.DisklessRootConfig) (*platforminitrd.DisklessRootMount, error) {
			got = cfg
			return &platforminitrd.DisklessRootMount{RootMount: cfg.RootMount}, nil
		})
		withFakeManager(t, nil, &seamError{op: "a diskless boot builds no manager"})

		require.NoError(t, runBoot(context.Background()))
		assert.Equal(t, bootRootMount, got.RootMount)
	})

	t.Run("a diskless root that does not mount fails the boot", func(t *testing.T) {
		withBootSeams(t)
		withBootFlags(t, true, "", disklessTestArgs())
		setFlag(t, &mountDisklessRoot, func(context.Context, platforminitrd.DisklessRootConfig) (*platforminitrd.DisklessRootMount, error) {
			return nil, &seamError{op: "diskless mount"}
		})

		err := runBoot(context.Background())
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Equal(t, "boot failed", wrapped.Msg)
		var cause *seamError
		require.ErrorAs(t, err, &cause)
		assert.Equal(t, "diskless mount", cause.op)
	})
}
