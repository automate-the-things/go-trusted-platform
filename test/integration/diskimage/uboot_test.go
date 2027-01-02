//go:build integration

package diskimage

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootonce"
	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/runner"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu/harness"
)

// ubootTimeout bounds the U-Boot-only session: U-Boot itself boots in
// seconds even under TCG, and an empty disk sends it to the prompt.
const ubootTimeout = 5 * time.Minute

// TestUBootTPMAndSecureBoot boots the qemu_arm64 U-Boot alone, with a
// swtpm behind tpm-tis-device and an empty disk, and asks it at its prompt
// what the image relies on: the TPM is found and is a 2.0 device, and the
// preseeded variables put the firmware in Secure Boot mode.
func TestUBootTPMAndSecureBoot(t *testing.T) {
	in := requireInputs(t)
	workDir := filepath.Join(in.workDir, "uboot")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	ctx, cancel := context.WithTimeout(context.Background(), ubootTimeout)
	defer cancel()
	logger := logging.DefaultLogger()

	cfg := &qemu.Config{
		Arch:              qemu.ArchAArch64,
		Firmware:          in.uboot,
		DiskPath:          filepath.Join(workDir, "empty.img"),
		DiskFormat:        qemu.DiskFormatRaw,
		DiskSize:          "64M",
		Memory:            1024,
		CPUs:              2,
		WorkDir:           workDir,
		EnableKVM:         true,
		NoGraphic:         true,
		NetworkMode:       "none",
		SerialLogFile:     filepath.Join(workDir, "serial.log"),
		ConsoleSocketPath: filepath.Join(workDir, "console.sock"),
	}
	tpm, _, err := harness.StartTPM(ctx, logger, cfg)
	require.NoError(t, err)
	defer harness.StopTPM(logger, tpm)

	vm, err := qemu.NewVM(cfg, logger)
	require.NoError(t, err)
	require.NoError(t, vm.CreateDisk())
	require.NoError(t, vm.Start(ctx, string(qemu.BootModeBoot)))
	defer func() { _ = vm.Stop() }()

	console, err := harness.DialConsole(ctx, cfg.ConsoleSocketPath)
	require.NoError(t, err)
	defer console.Close()

	// The console socket does not replay what U-Boot printed before the
	// client connected (wait=off), so the banner is checked in the serial
	// log at the end; the prompt is what the session waits for. Nothing on
	// the empty disk boots, so the standard boot flow ends there.
	_, err = console.Expect(ctx, "=> ")
	require.NoError(t, err, "U-Boot prompt after the failed autoboot")

	t.Run("tpm2 info finds the TIS device", func(t *testing.T) {
		console.Discard()
		require.NoError(t, console.SendLine("tpm2 autostart"))
		_, err := console.Expect(ctx, "=> ")
		require.NoError(t, err)
		console.Discard()
		require.NoError(t, console.SendLine("tpm2 info"))
		out, err := console.Expect(ctx, "=> ")
		require.NoError(t, err)
		assert.Contains(t, out, "v2.0", "a TPM 2.0 device is bound (tpm-tis-device via TPM2_MMIO): %q", out)
		assert.NotContains(t, out, "Unable to find TPM", "%q", out)
	})

	t.Run("SecureBoot is on from the preseeded variables", func(t *testing.T) {
		console.Discard()
		require.NoError(t, console.SendLine("printenv -e SecureBoot"))
		out, err := console.Expect(ctx, "=> ")
		require.NoError(t, err)
		assert.Contains(t, out, "SecureBoot:", "%q", out)
		assert.Contains(t, out, "00000000: 01", "SecureBoot=1 (PK is enrolled): %q", out)

		console.Discard()
		require.NoError(t, console.SendLine("printenv -e -n db"))
		out, err = console.Expect(ctx, "=> ")
		require.NoError(t, err)
		assert.NotContains(t, out, "not found", "the preseeded db is present: %q", out)
	})

	t.Run("the banner and the transcript are in the serial log", func(t *testing.T) {
		require.NoError(t, vm.Stop(), "stopping the VM flushes the chardev log")
		for _, needle := range []string{"U-Boot 20", "tpm2 info", "=> "} {
			found, err := harness.SerialContains(cfg.SerialLogFile, needle)
			require.NoError(t, err)
			assert.True(t, found, "serial log lacks %q", needle)
		}
	})
}

// What U-Boot and the guest print at a start, for telling the images apart.
const (
	stagedStart  = "Starting the staged image once"
	defaultStart = "Booting bootflow"
	kernelStart  = "Linux version"
)

// stagedStartTimeout bounds one boot up to the kernel's first line.
const stagedStartTimeout = 5 * time.Minute

// bootPartition is the EFI partition of a disk image, and a directory that
// stands for its mount point.
type bootPartition struct {
	fat   string // the mtools name of the partition
	mount string
}

// put copies a file of the mount point into the partition.
func (p bootPartition) put(t *testing.T, name string) {
	t.Helper()
	_, err := runner.Exec(t.Context(), "mcopy", "-o", "-i", p.fat, filepath.Join(p.mount, name), "::/"+name)
	require.NoError(t, err)
}

// get copies a file of the partition into the mount point and returns it.
func (p bootPartition) get(t *testing.T, name string) []byte {
	t.Helper()
	local := filepath.Join(p.mount, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(local), 0o755))
	_, err := runner.Exec(t.Context(), "mcopy", "-n", "-i", p.fat, "::/"+name, local)
	require.NoError(t, err)
	content, err := os.ReadFile(local)
	require.NoError(t, err)
	return content
}

// TestUBootStartsTheStagedImageOnce boots one disk again and again and asks each
// time which image U-Boot started. The staged image is a copy of the image's own
// signed UKI, so both pass the same Secure Boot check. Each boot is cut at the
// first line of its kernel, which is also what an interrupted start looks like.
func TestUBootStartsTheStagedImageOnce(t *testing.T) {
	in := requireInputs(t)
	workDir := filepath.Join(in.workDir, "bootonce")
	disk := filepath.Join(workDir, "disk.img")

	// boot starts the disk, waits for needle and returns the transcript.
	boot := func(t *testing.T, name, image, needle string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), stagedStartTimeout)
		defer cancel()
		serial := filepath.Join(workDir, name+".log")
		_, err := pkgdiskimage.Boot(ctx, pkgdiskimage.BootOptions{
			Image:     image,
			InPlace:   image == disk,
			Firmware:  in.uboot,
			WorkDir:   workDir,
			SerialLog: serial,
			Expect:    needle,
			Logger:    logging.DefaultLogger(),
		})
		require.NoError(t, err, "%s", bootLogReport(serial))
		transcript, err := os.ReadFile(serial)
		require.NoError(t, err)
		return string(transcript)
	}

	first := boot(t, "as-installed", in.image, kernelStart)
	require.Contains(t, first, defaultStart, "the image as built starts its default UKI")
	require.NotContains(t, first, stagedStart)

	report, err := pkgdiskimage.Inspect(t.Context(), disk, nil)
	require.NoError(t, err)
	require.NotNil(t, report.ESP, "the image has an EFI partition")
	partition := bootPartition{
		fat:   fmt.Sprintf("%s@@%d", disk, report.ESP.OffsetBytes()),
		mount: t.TempDir(),
	}
	require.Equal(t, []byte{0xbd, 0x01, 0x00, 0x00}, partition.get(t, bootonce.UBootCountFile),
		"the installer wrote the boot count file with nothing armed, and U-Boot left it")
	uki := partition.get(t, report.UKIPath)

	stage := func(t *testing.T, content []byte) {
		t.Helper()
		local := filepath.Join(partition.mount, bootonce.UBootImage)
		require.NoError(t, os.MkdirAll(filepath.Dir(local), 0o755))
		require.NoError(t, os.WriteFile(local, content, 0o600))
		partition.put(t, bootonce.UBootImage)
	}
	if !slices.ContainsFunc(report.ESPFiles, func(name string) bool { return strings.HasPrefix(name, "EFI/Linux/") }) {
		_, err := runner.Exec(t.Context(), "mmd", "-i", partition.fat, "::/EFI/Linux")
		require.NoError(t, err)
	}
	means, err := bootonce.NewUBoot(bootonce.UBootConfig{BootPartition: partition.mount})
	require.NoError(t, err)
	arm := func(t *testing.T) {
		t.Helper()
		require.NoError(t, means.Arm())
		partition.put(t, bootonce.UBootCountFile)
	}
	startedOnce := func(t *testing.T) bool {
		t.Helper()
		partition.get(t, bootonce.UBootCountFile)
		started, err := means.StartedOnce()
		require.NoError(t, err)
		return started
	}

	stage(t, uki)
	out := boot(t, "staged-not-armed", disk, kernelStart)
	assert.NotContains(t, out, stagedStart, "a staged image that is not armed is not started")
	assert.Contains(t, out, defaultStart)
	assert.False(t, startedOnce(t))

	arm(t)
	out = boot(t, "armed", disk, kernelStart)
	assert.Contains(t, out, stagedStart, "the first start after Arm is the staged image")
	assert.NotContains(t, out, defaultStart)
	assert.True(t, startedOnce(t))

	out = boot(t, "after-the-staged-start", disk, kernelStart)
	assert.NotContains(t, out, stagedStart, "the staged image starts once")
	assert.Contains(t, out, defaultStart)
	assert.False(t, startedOnce(t))

	// One changed byte breaks the signature of the staged image.
	damaged := slices.Clone(uki)
	damaged[len(damaged)/2] ^= 0xff
	stage(t, damaged)
	arm(t)
	out = boot(t, "refused", disk, kernelStart)
	assert.Contains(t, out, stagedStart)
	assert.Contains(t, out, "Image not authenticated", "the staged image is checked against db")
	assert.Contains(t, out, defaultStart, "a refused staged image is followed by the default one")
	assert.False(t, startedOnce(t))

	stage(t, uki)
	arm(t)
	require.NoError(t, means.Disarm())
	partition.put(t, bootonce.UBootCountFile)
	out = boot(t, "disarmed", disk, kernelStart)
	assert.NotContains(t, out, stagedStart, "Disarm takes the request back")
	assert.Contains(t, out, defaultStart)
}
