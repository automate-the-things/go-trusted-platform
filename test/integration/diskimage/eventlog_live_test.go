//go:build integration && eventlog_live

package diskimage

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/measure"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu/harness"
)

const (
	// eventLogCommand prints the guest's TCG event log between the markers
	// decodeEventLogCapture looks for.
	eventLogCommand = "echo " + eventLogBeginMarker +
		"; base64 /sys/kernel/security/tpm0/binary_bios_measurements; echo " + eventLogEndMarker
	// eventLogRetry is how long one attempt waits for the capture before
	// the command is sent again (the shell may not be up yet after login).
	eventLogRetry = 10 * time.Second
)

// TestBootEventLogMatchesTheSignedManifest boots the aarch64 stand-in image
// under swtpm, copies the guest's binary_bios_measurements out over the
// serial console and checks it against the image's signed measurement
// manifest (docs/SPEC.md: every signed image's manifest reproduces the live
// event log). It needs the suite's inputs and DISKIMAGE_MANIFEST_ROOTS, and
// fails when one is unset; it logs in as DISKIMAGE_CONSOLE_LOGIN with
// DISKIMAGE_CONSOLE_PASSWORD (default root and the installer's default root
// password). The eventlog_live build tag keeps it out of the default
// integration run (make integration-test-diskimage-eventlog sets it).
func TestBootEventLogMatchesTheSignedManifest(t *testing.T) {
	in, signed, roots, cred := eventLogInputs(t)
	// The boot works on a copy, so hash the image itself first.
	imageSHA256 := hashFile(t, in.image)

	workDir := filepath.Join(t.TempDir(), "eventlog")
	eventLog := bootForEventLog(t, firstBootTimeout, pkgdiskimage.BootOptions{
		Image:         in.image,
		Firmware:      in.uboot,
		WorkDir:       workDir,
		SerialLog:     filepath.Join(workDir, "boot.log"),
		ConsoleSocket: filepath.Join(workDir, "console.sock"),
	}, firstBootMilestones, cred)

	if _, err := measure.CheckManifestEventLog(signed, imageSHA256, roots, time.Now(), eventLog); err != nil {
		t.Fatalf("the boot's event log against %s: %v", pkgdiskimage.ManifestPath(in.image), err)
	}
}

// TestBootEventLog_TwoStartsGiveOneRegister11 starts one image twice, the
// second time from the disk and the TPM the first start left, and replays
// both event logs. Register 11 has one value in every bank of the manifest:
// systemd-stub measures the UKI's sections into it, and nothing that differs
// between two starts. Each log must also give the signed manifest's values.
// Inputs as for TestBootEventLogMatchesTheSignedManifest.
func TestBootEventLog_TwoStartsGiveOneRegister11(t *testing.T) {
	in, signed, roots, cred := eventLogInputs(t)
	imageSHA256 := hashFile(t, in.image)

	workDir := filepath.Join(t.TempDir(), "eventlog-twice")
	starts := []struct {
		name       string
		image      string
		inPlace    bool
		timeout    time.Duration
		milestones []string
	}{
		{"start1", in.image, false, firstBootTimeout, firstBootMilestones},
		{"start2", filepath.Join(workDir, "disk.img"), true, secondBootTimeout, secondBootMilestones},
	}
	first := map[crypto.Hash][]byte{}
	for i, start := range starts {
		raw := bootForEventLog(t, start.timeout, pkgdiskimage.BootOptions{
			Image:         start.image,
			InPlace:       start.inPlace,
			Firmware:      in.uboot,
			WorkDir:       workDir,
			SerialLog:     filepath.Join(workDir, start.name+".log"),
			ConsoleSocket: filepath.Join(workDir, start.name+".sock"),
		}, start.milestones, cred)

		sm, err := measure.CheckManifestEventLog(signed, imageSHA256, roots, time.Now(), raw)
		if err != nil {
			t.Fatalf("%s: the event log against %s: %v", start.name, pkgdiskimage.ManifestPath(in.image), err)
		}
		events, err := measure.ParseEventLog(raw)
		require.NoError(t, err)
		for _, bank := range sm.Manifest.Banks {
			pcrs, err := measure.ReplayEventLog(events, bank.Hash)
			require.NoError(t, err)
			got, extended := pcrs[11]
			if !extended {
				t.Fatalf("%s: the %v log extends nothing into register 11", start.name, bank.Hash)
			}
			t.Logf("%s: %v register 11 is %x", start.name, bank.Hash, got)
			if i == 0 {
				first[bank.Hash] = got
				continue
			}
			require.Equalf(t, first[bank.Hash], got, "%v register 11 differs between two starts of one image", bank.Hash)
		}
	}
}

// eventLogInputs resolves what a live event log check needs: the suite's
// inputs, the image's signed manifest, the roots its signature verifies to
// and the console account. An unset or unreadable input fails the test.
func eventLogInputs(t *testing.T) (inputs, []byte, *x509.CertPool, consoleCredentials) {
	t.Helper()
	in := requireInputs(t)
	rootsPath, err := manifestRootsFromEnv(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := os.ReadFile(pkgdiskimage.ManifestPath(in.image))
	require.NoError(t, err)
	pem, err := os.ReadFile(rootsPath)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatalf("%s holds no PEM certificate", rootsPath)
	}
	return in, signed, roots, consoleCredentialsFromEnv(os.Getenv)
}

// bootForEventLog starts opts' image, waits for the last of milestones, logs
// in at the console and returns the guest's event log. The VM and its
// software TPM are stopped before it returns.
func bootForEventLog(t *testing.T, timeout time.Duration, opts pkgdiskimage.BootOptions, milestones []string, cred consoleCredentials) []byte {
	t.Helper()
	opts.Logger = logging.DefaultLogger()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	vmCtx, stopVM := context.WithCancel(ctx)
	booted := make(chan error, 1)
	go func() {
		_, err := pkgdiskimage.Boot(vmCtx, opts)
		booted <- err
	}()
	// Stop the VM at the end and wait for Boot to tear down QEMU and swtpm;
	// its error then is the cancellation, and an early end of the boot
	// already fails the console waits below.
	defer func() {
		stopVM()
		<-booted
	}()

	console, err := harness.DialConsole(ctx, opts.ConsoleSocket)
	require.NoError(t, err)
	defer console.Close()

	last := milestones[len(milestones)-1]
	if _, err := console.Expect(ctx, last); err != nil {
		t.Fatalf("waiting for %q: %v\n%s", last, err, harness.MissingMilestone(opts.SerialLog, milestones))
	}
	console.Discard()
	require.NoError(t, loginAtConsole(ctx, console, cred, passwordPromptWait))

	captured, err := captureEventLog(ctx, console)
	if err != nil {
		if strings.Contains(console.Transcript(), "Login incorrect") {
			t.Fatalf("%s=%s was refused; set %s to the account's password: %v", envConsoleLogin, cred.login, envConsolePassword, err)
		}
		t.Fatalf("capturing the event log: %v", err)
	}
	eventLog, err := decodeEventLogCapture(captured)
	require.NoError(t, err)
	return eventLog
}

// captureEventLog sends eventLogCommand until the guest answers with an
// EVENTLOG-END line, and returns the transcript up to it. The marker is
// matched after a newline so the echoed command line does not end the wait.
func captureEventLog(ctx context.Context, console *harness.Console) (string, error) {
	for {
		if err := console.SendLine(eventLogCommand); err != nil {
			return "", err
		}
		attempt, cancel := context.WithTimeout(ctx, eventLogRetry)
		out, err := console.Expect(attempt, "\n"+eventLogEndMarker)
		cancel()
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return out, err
		}
		var timeout *harness.ConsoleTimeoutError
		if !errors.As(err, &timeout) {
			return out, err
		}
	}
}

// hashFile returns the SHA-256 of the file at path, read as a stream.
func hashFile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	require.NoError(t, err)
	return h.Sum(nil)
}
