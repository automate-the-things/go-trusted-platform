package iso

import (
	"context"
	"debug/elf"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// StageMedia used to detect these missing inputs and then warn past them, so
// the build exited 0 with media that lacked them (#353). Each is required
// only under a condition: platform-initrd when platformd is staged (the
// initramfs unlock hook runs it), the CA bundle and objcopy when the build
// names them. Unset, they are skipped; named or implied and missing, the
// build fails.

func TestStageInstallMedia_MissingPlatformInitrdIsFatal(t *testing.T) {
	build := stageBuild(t, elf.EM_X86_64)
	require.NoError(t, os.Remove(filepath.Join(filepath.Dir(build.PlatformdBinary), "platform-initrd")))

	_, err := StageInstallMedia(context.Background(), build, "media", InstallerOverrides{}, nil, logging.DefaultLogger())
	require.Error(t, err, "platformd is staged without the platform-initrd beside it")
	require.ErrorContains(t, err, "platform-initrd")
}

func TestStageInstallMedia_PlatformInitrdIsStaged(t *testing.T) {
	build := stageBuild(t, elf.EM_X86_64)
	media, err := StageInstallMedia(context.Background(), build, "media", InstallerOverrides{}, nil, logging.DefaultLogger())
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(media.Dir, "platformd-bin", "platform-initrd"))
}

func TestStageInstallMedia_NamedCABundleMissingIsFatal(t *testing.T) {
	build := stageBuild(t, elf.EM_X86_64)
	build.CABundlePath = filepath.Join(t.TempDir(), "ca-bundle.pem")

	_, err := StageInstallMedia(context.Background(), build, "media", InstallerOverrides{}, nil, logging.DefaultLogger())
	require.Error(t, err, "the build names a CA bundle that does not exist")
	require.ErrorContains(t, err, "CA bundle")
}

func TestStageInstallMedia_NamedCABundleIsStaged(t *testing.T) {
	build := stageBuild(t, elf.EM_X86_64)
	build.CABundlePath = filepath.Join(t.TempDir(), "ca-bundle.pem")
	require.NoError(t, os.WriteFile(build.CABundlePath, []byte("bundle"), 0o644))

	media, err := StageInstallMedia(context.Background(), build, "media", InstallerOverrides{}, nil, logging.DefaultLogger())
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(media.Dir, "configs", "ca-bundle.pem"))
	require.NoError(t, err)
	require.Equal(t, "bundle", string(got))
}

func stageMediaConfig(t *testing.T) *PlatformISOConfig {
	t.Helper()
	cfg := validPlatformISOConfig()
	cfg.Directories.Work = t.TempDir()
	cfg.Platform.ConfigServerURL = "https://config.example.invalid"
	cfg.Build.PreFetch = false
	cfg.SetDefaults()
	return cfg
}

func TestStageMedia_NamedObjcopyMissingIsFatal(t *testing.T) {
	cfg := stageMediaConfig(t)
	cfg.Platform.ObjcopyBinary = filepath.Join(t.TempDir(), "objcopy")

	err := NewCustomizer(cfg, logging.DefaultLogger()).StageMedia(context.Background())
	require.Error(t, err, "the build names an objcopy binary that does not exist")
	require.ErrorContains(t, err, "objcopy")
}

func TestStageMedia_DefaultObjcopyIsNotStaged(t *testing.T) {
	cfg := stageMediaConfig(t)
	require.Equal(t, "objcopy", cfg.Platform.ObjcopyBinary, "the default names the target's own objcopy")

	require.NoError(t, NewCustomizer(cfg, logging.DefaultLogger()).StageMedia(context.Background()))
	require.NoFileExists(t, filepath.Join(cfg.Directories.ISO, "platformd-bin", "objcopy"))
}
