//go:build integration

package diskimage

import (
	"context"
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu/harness"
	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

const (
	// seedTrustKeySuffix is what the image targets append to an image's path
	// for the public key they built it with.
	seedTrustKeySuffix = ".seed-trust.pem"
	bootUKIPath        = "EFI/BOOT/BOOTAA64.EFI"

	cmdlineBeginMarker = "CMDLINE-BEGIN"
	cmdlineEndMarker   = "CMDLINE-END"
	// cmdlineCommand prints the booted kernel's command line between the
	// markers. The quotes inside each marker keep the echoed command from
	// holding either of them.
	cmdlineCommand = `echo CMDLINE-""BEGIN; cat /proc/cmdline; echo CMDLINE-""END`
	// cmdlineRetry is how long one attempt waits for the answer before the
	// command is sent again (the shell may not be up yet after login).
	cmdlineRetry = 10 * time.Second
)

// TestImageCarriesSeedTrustKey proves that the seed trust key an image was
// built with is in the signed UKI's command line of both images, and that
// the booted stand-in reads the same pin from /proc/cmdline. The key is the
// file the image targets leave beside the image.
func TestImageCarriesSeedTrustKey(t *testing.T) {
	in := requireInputs(t)

	for _, image := range []struct{ name, path string }{{"qemu-virt", in.image}, {"rpi", in.rpiImage}} {
		t.Run(image.name+" UKI", func(t *testing.T) {
			assertSeedTrustPin(t, image.path, imageCmdline(t, image.path))
		})
	}

	t.Run("booted node", func(t *testing.T) {
		assertSeedTrustPin(t, in.image, bootedCmdline(t, in))
	})
}

// assertSeedTrustPin checks that cmdline pins exactly the keys image was
// built with.
func assertSeedTrustPin(t *testing.T, image, cmdline string) {
	t.Helper()
	keyFile := image + seedTrustKeySuffix
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatal(&MissingInputError{Variable: "seed trust key", Path: keyFile, Err: err})
	}
	keys, err := seedtrust.ReadKeyFile(keyFile)
	require.NoError(t, err)
	want := make(seedtrust.Pin, 0, len(keys))
	for _, spki := range keys {
		digest, err := seedtrust.DigestOfSPKI(crypto.SHA384, spki)
		require.NoError(t, err)
		want = append(want, digest)
	}

	pin, err := seedtrust.FromCmdline(cmdline)
	require.NoError(t, err, "command line %q", cmdline)
	assert.Equal(t, want, pin, "command line %q", cmdline)
}

// imageCmdline returns the command line of the UKI on image's EFI partition.
func imageCmdline(t *testing.T, image string) string {
	t.Helper()
	dir := t.TempDir()
	_, err := pkgdiskimage.ExtractESP(context.Background(), image, dir, func(name string) bool {
		return strings.EqualFold(name, bootUKIPath)
	}, nil)
	require.NoError(t, err)
	parsed, err := uki.NewParser(logging.DefaultLogger()).ParseFile(filepath.Join(dir, filepath.FromSlash(bootUKIPath)))
	require.NoError(t, err)
	return parsed.Cmdline
}

// bootedCmdline boots a copy of the stand-in image with fresh TPM state,
// logs in at its console and returns /proc/cmdline.
func bootedCmdline(t *testing.T, in inputs) string {
	t.Helper()
	workDir := filepath.Join(t.TempDir(), "boot")
	serialLog := filepath.Join(workDir, "boot.log")
	socket := filepath.Join(workDir, "console.sock")

	ctx, cancel := context.WithTimeout(context.Background(), firstBootTimeout)
	defer cancel()
	vmCtx, stopVM := context.WithCancel(ctx)
	booted := make(chan error, 1)
	go func() {
		_, err := pkgdiskimage.Boot(vmCtx, pkgdiskimage.BootOptions{
			Image:         in.image,
			Firmware:      in.uboot,
			WorkDir:       workDir,
			SerialLog:     serialLog,
			ConsoleSocket: socket,
			Logger:        logging.DefaultLogger(),
		})
		booted <- err
	}()
	// Boot returns once QEMU and swtpm are gone; its error is then the
	// cancellation, and a boot that ends early fails the waits below.
	defer func() {
		stopVM()
		<-booted
	}()

	console, err := harness.DialConsole(ctx, socket)
	require.NoError(t, err)
	defer console.Close()

	last := firstBootMilestones[len(firstBootMilestones)-1]
	if _, err := console.Expect(ctx, last); err != nil {
		t.Fatalf("waiting for %q: %v\n%s\n%s", last, err, harness.MissingMilestone(serialLog, firstBootMilestones), bootLogReport(serialLog))
	}
	console.Discard()
	require.NoError(t, loginAtConsole(ctx, console, consoleCredentialsFromEnv(os.Getenv), passwordPromptWait))

	for {
		require.NoError(t, console.SendLine(cmdlineCommand))
		attempt, cancelAttempt := context.WithTimeout(ctx, cmdlineRetry)
		out, err := console.Expect(attempt, cmdlineEndMarker)
		cancelAttempt()
		if err == nil {
			cmdline, ok := cmdlineFromTranscript(out)
			require.True(t, ok, "no command line between the markers of %q", out)
			return cmdline
		}
		var timeout *harness.ConsoleTimeoutError
		if ctx.Err() != nil || !errors.As(err, &timeout) {
			t.Fatalf("reading /proc/cmdline: %v\n%s", err, bootLogReport(serialLog))
		}
	}
}

// cmdlineFromTranscript cuts the text between the last begin marker and the
// end marker after it out of a console transcript.
func cmdlineFromTranscript(transcript string) (string, bool) {
	begin := strings.LastIndex(transcript, cmdlineBeginMarker)
	if begin < 0 {
		return "", false
	}
	body, _, found := strings.Cut(transcript[begin+len(cmdlineBeginMarker):], cmdlineEndMarker)
	body = strings.TrimSpace(body)
	return body, found && body != ""
}

// TestCmdlineFromTranscript needs no image: it checks that the echoed
// command is not taken for the guest's answer.
func TestCmdlineFromTranscript(t *testing.T) {
	echoed := "node:~# " + cmdlineCommand + "\r\n"

	got, ok := cmdlineFromTranscript(echoed + "CMDLINE-BEGIN\r\nroot=/dev/vda2 quiet\r\nCMDLINE-END")
	assert.True(t, ok)
	assert.Equal(t, "root=/dev/vda2 quiet", got)

	for name, transcript := range map[string]string{
		"echo only":     echoed,
		"no end":        echoed + "CMDLINE-BEGIN\r\nroot=/dev/vda2\r\n",
		"empty command": echoed + "CMDLINE-BEGIN\r\nCMDLINE-END",
	} {
		_, ok := cmdlineFromTranscript(transcript)
		assert.False(t, ok, name)
	}
}
