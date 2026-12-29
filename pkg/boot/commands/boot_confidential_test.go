package commands

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platforminitrd "github.com/jeremyhahn/go-trusted-platform/pkg/initrd"
)

func confidentialTestArgs() string {
	params := disklessroot.ConfidentialParams{
		Hash:       disklessroot.HashAlgorithm,
		RootHash:   strings.Repeat("ab", 32),
		Salt:       strings.Repeat("cd", 32),
		RootFSSize: 4 * disklessroot.BlockSize,
		VeritySize: disklessroot.BlockSize,
	}
	return strings.Join(params.Args(), " ")
}

// withConfidentialBoot points a boot at cmdline, with an installer container
// on the ESP, and records which way the root was opened. mountErr is what the
// confidential mount returns.
func withConfidentialBoot(t *testing.T, diskless bool, device, cmdline string, mountErr error) (*[]string, *platforminitrd.ConfidentialRootConfig) {
	t.Helper()
	withBootSeams(t)
	withMountedInstaller(t)
	withBootFlags(t, diskless, device, cmdline)
	steps := &[]string{}
	got := &platforminitrd.ConfidentialRootConfig{}
	setFlag(t, &mountConfidentialRoot, func(_ context.Context, cfg platforminitrd.ConfidentialRootConfig) (*platforminitrd.ConfidentialRootMount, error) {
		*steps = append(*steps, "confidential")
		*got = cfg
		if mountErr != nil {
			return nil, mountErr
		}
		return &platforminitrd.ConfidentialRootMount{RootMount: cfg.RootMount}, nil
	})
	setFlag(t, &mountDisklessRoot, func(context.Context, platforminitrd.DisklessRootConfig) (*platforminitrd.DisklessRootMount, error) {
		*steps = append(*steps, "diskless")
		return nil, &seamError{op: "diskless mount"}
	})
	setFlag(t, &attachDisklessNBD, func(context.Context) (string, error) {
		*steps = append(*steps, "nbd")
		return "", &seamError{op: "nbd attach"}
	})
	setFlag(t, &setupLoopDevice, func(string) (string, error) {
		*steps = append(*steps, "installer")
		return "", &seamError{op: "installer"}
	})
	setFlag(t, &createManager, func(context.Context, *logging.Logger, *platforminitrd.Config, string) (platforminitrd.Manager, error) {
		*steps = append(*steps, "unlock")
		return nil, &seamError{op: "unlock"}
	})
	return steps, got
}

func TestBoot_ConfidentialNeverUnlocksADevice(t *testing.T) {
	valid := confidentialTestArgs()
	for name, tc := range map[string]struct {
		diskless bool
		device   string
		cmdline  string
		mountErr error
		want     []string
	}{
		"valid line":              {cmdline: "console=ttyS0 " + valid, want: []string{"confidential"}},
		"root does not mount":     {cmdline: valid, mountErr: &seamError{op: "verity"}, want: []string{"confidential"}},
		"--device":                {device: "/dev/vda2", cmdline: valid},
		"--diskless":              {diskless: true, cmdline: valid},
		"no parameters":           {device: "/dev/vda2", cmdline: "platform_boot_model=confidential"},
		"beside the disk model":   {device: "/dev/vda2", cmdline: "platform_boot_model=disk " + valid},
		"beside the nbd model":    {cmdline: valid + " platform_boot_model=diskless-nbd"},
		"with a root address":     {diskless: true, cmdline: valid + " " + disklessroot.ParamRootFSURL + "=http://boot.example.com/root"},
		"with an image to write":  {cmdline: valid + " " + disklessroot.ParamBootImage + "=http://boot.example.com/image"},
		"with a wrong hash name":  {cmdline: strings.Replace(valid, "=sha256", "=sha1", 1)},
		"with a second root hash": {cmdline: valid + " " + disklessroot.ParamRootHash + "=" + strings.Repeat("ef", 32)},
	} {
		t.Run(name, func(t *testing.T) {
			steps, got := withConfidentialBoot(t, tc.diskless, tc.device, tc.cmdline, tc.mountErr)
			// An emergency shell would hand the guest to whoever has its
			// console; /bin/false stands for it and fails differently.
			setFlag(t, &bootEmergency, true)
			t.Setenv("SHELL", "/bin/false")

			err := runBoot(context.Background())
			assert.ElementsMatch(t, tc.want, *steps)
			switch {
			case tc.mountErr != nil:
				require.ErrorIs(t, err, tc.mountErr)
			case tc.want == nil:
				require.Error(t, err)
			default:
				require.NoError(t, err)
				assert.Equal(t, strings.Repeat("ab", 32), got.Params.RootHash)
				assert.Equal(t, bootRootMount, got.RootMount)
				assert.Equal(t, bootDisklessWork, got.WorkDir)
			}
		})
	}
}

func TestBoot_UnreadableCmdlineOpensNothing(t *testing.T) {
	steps, _ := withConfidentialBoot(t, false, "/dev/vda2", "", nil)
	procCmdlinePath = filepath.Join(t.TempDir(), "missing")
	require.ErrorIs(t, runBoot(context.Background()), os.ErrNotExist)
	assert.Empty(t, *steps)
}

func TestBoot_OtherModelsNeverMountTheConfidentialRoot(t *testing.T) {
	for name, tc := range map[string]struct {
		diskless bool
		device   string
		cmdline  string
		want     []string
	}{
		"disk":         {device: "/dev/vda2", cmdline: "quiet", want: []string{"installer", "unlock"}},
		"diskless":     {diskless: true, cmdline: disklessTestArgs(), want: []string{"diskless"}},
		"diskless-nbd": {cmdline: "platform_boot_model=diskless-nbd", want: []string{"nbd"}},
	} {
		t.Run(name, func(t *testing.T) {
			steps, _ := withConfidentialBoot(t, tc.diskless, tc.device, tc.cmdline, nil)
			require.Error(t, runBoot(context.Background()))
			assert.Equal(t, tc.want, *steps)
		})
	}
}
