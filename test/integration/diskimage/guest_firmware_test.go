//go:build integration

package diskimage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/guestfirmware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

// The guest firmware runs here on an ordinary emulated machine. QEMU writes
// the table of image hashes only for an SEV-SNP guest, so the tests write the
// table into the memory of the machine with the loader device, at the address
// the firmware file names.

const (
	envGuestFirmware = "DISKIMAGE_GUEST_FIRMWARE"

	// guestBootTimeout is for a machine without KVM. A boot takes seconds.
	guestBootTimeout = 3 * time.Minute
	// guestSettle is how long a machine that refused an image is watched
	// for a start of that image.
	guestSettle = 2 * time.Second

	guestImageStarted   = "guest image: started"
	guestShimStarted    = "shim image: started"
	guestStopped        = "Guest firmware: stopped, no verified image: "
	guestHashRefused    = `VerifyBlob: Hash comparison failed for "kernel"`
	guestHashesVerified = `VerifyBlob: Hash comparison succeeded for "kernel"`
)

// guestMachine is one boot of the guest firmware.
type guestMachine struct {
	firmware string
	kernel   string
	hashes   []byte
	shim     string
}

// guestOutput is what a machine wrote: the console of the guest, and the
// debug messages of the firmware.
type guestOutput struct {
	console []byte
	debug   []byte
}

// guestFixture is the firmware with keys, and the key that signs its images.
type guestFixture struct {
	dir      string
	firmware *guestfirmware.Firmware
	path     string
	signer   authenticode.Authenticode
}

func TestGuestFirmware_StartsASignedImage(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	image := f.signedImage(t, "image", guestImageStarted)

	out := f.boot(t, guestMachine{kernel: image, hashes: guestHashTable(t, image)}, guestImageStarted)
	if !bytes.Contains(out.debug, []byte(guestHashesVerified)) {
		t.Fatalf("the image started and the firmware did not compare its hash\n%s", out.tail())
	}
}

func TestGuestFirmware_UnsignedImageRefused(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	image := f.image(t, "unsigned", guestImageStarted)

	out := f.boot(t, guestMachine{kernel: image, hashes: guestHashTable(t, image)}, guestStopped)
	if !bytes.Contains(out.debug, []byte(guestHashesVerified)) {
		t.Fatalf("the hash of the image was refused, so its signature was never checked\n%s", out.tail())
	}
	out.requireNotStarted(t)
}

// An image signed by a key that is not in the firmware is as good as unsigned.
func TestGuestFirmware_ImageOfAnotherKeyRefused(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	signer, _ := newGuestKey(t)
	image := f.sign(t, signer, f.image(t, "unsigned", guestImageStarted), "other-key")

	out := f.boot(t, guestMachine{kernel: image, hashes: guestHashTable(t, image)}, guestStopped)
	if !bytes.Contains(out.debug, []byte(guestHashesVerified)) {
		t.Fatalf("the hash of the image was refused, so its signature was never checked\n%s", out.tail())
	}
	out.requireNotStarted(t)
}

func TestGuestFirmware_ImageOfAnotherHashRefused(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	measured := f.signedImage(t, "measured", guestImageStarted)
	other := f.signedImage(t, "other", guestImageStarted+" (other)")

	out := f.boot(t, guestMachine{kernel: other, hashes: guestHashTable(t, measured)}, guestHashRefused)
	out.requireNotStarted(t)
}

func TestGuestFirmware_NoHashPageStartsNothing(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	image := f.signedImage(t, "image", guestImageStarted)

	out := f.boot(t, guestMachine{kernel: image}, guestStopped)
	out.requireNotStarted(t)
}

func TestGuestFirmware_NoImageStops(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)

	f.boot(t, guestMachine{}, guestStopped)
}

// The host can pass a boot loader beside the image, and the firmware does not
// compare it with a hash. A loader the owner signed is still not started.
func TestGuestFirmware_ShimOfTheHostIgnored(t *testing.T) {
	t.Parallel()
	f := newGuestFixture(t)
	image := f.signedImage(t, "image", guestImageStarted)
	shim := f.signedImage(t, "shim", guestShimStarted)

	out := f.boot(t, guestMachine{kernel: image, hashes: guestHashTable(t, image), shim: shim}, guestImageStarted)
	if bytes.Contains(out.console, []byte(guestShimStarted)) {
		t.Fatalf("the firmware started the loader the host passed\n%s", out.tail())
	}
}

// newGuestFixture writes new keys into the built firmware.
func newGuestFixture(t *testing.T) *guestFixture {
	t.Helper()
	built := os.Getenv(envGuestFirmware)
	if built == "" {
		t.Fatal(&MissingInputError{Variable: envGuestFirmware})
	}
	firmware, err := guestfirmware.Open(built)
	if err != nil {
		t.Fatal(&MissingInputError{Variable: envGuestFirmware, Path: built, Err: err})
	}

	_, pk := newGuestKey(t)
	_, kek := newGuestKey(t)
	signer, db := newGuestKey(t)
	firmware, err = firmware.WithKeys(guestfirmware.Keys{PK: pk, KEK: kek, DB: db, Owner: uefi.EFIGlobalVariable})
	if err != nil {
		t.Fatalf("write the keys into the firmware: %v", err)
	}

	f := &guestFixture{dir: t.TempDir(), firmware: firmware, signer: signer}
	f.path = f.write(t, "firmware.fd", firmware.Bytes())
	return f
}

func newGuestKey(t *testing.T) (authenticode.Authenticode, *x509.Certificate) {
	t.Helper()
	keyPath, certPath := authenticodetest.WriteKeyPair(t, t.TempDir())
	signer, err := authenticode.NewFileSigner(t.Context(), keyPath, certPath, logging.NewFromSlog(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("open the signing key: %v", err)
	}
	cert, err := authenticode.LoadCertificate(certPath)
	if err != nil {
		t.Fatalf("read the certificate: %v", err)
	}
	return signer, cert
}

func (f *guestFixture) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// image writes an EFI application that prints one line and then waits.
func (f *guestFixture) image(t *testing.T, name, line string) string {
	t.Helper()
	// Where MinimalPE has the code: the raw data of its only section, of
	// which the section header maps the first 0x100 bytes.
	const codeOffset, codeSize = 0x200, 0x100
	code := []byte{
		0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
		0x48, 0x8b, 0x4a, 0x40, // mov rcx, [rdx+0x40]: SystemTable->ConOut
		0x48, 0x8d, 0x15, 0x05, 0x00, 0x00, 0x00, // lea rdx, [rip+5]: the line
		0xff, 0x51, 0x08, // call [rcx+8]: OutputString
		0xeb, 0xfe, // jmp to itself
	}
	for _, unit := range utf16.Encode([]rune(line + "\r\n\x00")) {
		code = binary.LittleEndian.AppendUint16(code, unit)
	}
	if len(code) > codeSize {
		t.Fatalf("the image has %d bytes of code, and room for %d", len(code), codeSize)
	}
	pe := authenticodetest.MinimalPE(authenticodetest.MachineAMD64)
	copy(pe[codeOffset:], code)
	return f.write(t, name+".efi", pe)
}

func (f *guestFixture) sign(t *testing.T, signer authenticode.Authenticode, image, name string) string {
	t.Helper()
	signed := filepath.Join(f.dir, name+".signed.efi")
	if err := signer.SignFile(image, signed); err != nil {
		t.Fatalf("sign %s: %v", name, err)
	}
	return signed
}

func (f *guestFixture) signedImage(t *testing.T, name, line string) string {
	t.Helper()
	return f.sign(t, f.signer, f.image(t, name, line), name)
}

// boot runs the machine until its output has the text, and fails the test if
// it never has. A machine that is to refuse its image is watched a little
// longer, and the output includes that time.
func (f *guestFixture) boot(t *testing.T, m guestMachine, until string) guestOutput {
	t.Helper()
	logs := guestLogDir(t)
	console, debug := filepath.Join(logs, "console.log"), filepath.Join(logs, "firmware.log")
	args := []string{
		"-accel", "tcg", "-machine", "q35", "-cpu", "max", "-m", "512",
		"-nodefaults", "-display", "none", "-no-reboot",
		"-bios", f.path,
		"-serial", "file:" + console,
		"-debugcon", "file:" + debug, "-global", "isa-debugcon.iobase=0x402",
	}
	if m.kernel != "" {
		args = append(args, "-kernel", m.kernel)
	}
	if m.shim != "" {
		args = append(args, "-fw_cfg", "name=etc/boot/shim,file="+m.shim)
	}
	if m.hashes != nil {
		page := f.firmware.HashPage()
		if len(m.hashes) > int(page.Size) {
			t.Fatalf("the hash table is %d bytes and the page %d", len(m.hashes), page.Size)
		}
		table := f.write(t, "hashes.bin", m.hashes)
		args = append(args, "-device", fmt.Sprintf("loader,file=%s,addr=%#x,force-raw=on", table, page.Address))
	}

	ctx, cancel := context.WithTimeout(t.Context(), guestBootTimeout)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start QEMU: %v", err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		cancel()
		<-exited
	}()

	read := func() guestOutput {
		var out guestOutput
		// Both files are absent until QEMU opens them.
		out.console, _ = os.ReadFile(console)
		out.debug, _ = os.ReadFile(debug)
		return out
	}
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		out := read()
		if bytes.Contains(out.console, []byte(until)) || bytes.Contains(out.debug, []byte(until)) {
			break
		}
		select {
		case <-exited:
			t.Fatalf("QEMU ended before the machine wrote %q: %v\n%s\n%s", until, exitErr, stderr.String(), read().tail())
		case <-poll.C:
		}
	}
	if until != guestImageStarted {
		select {
		case <-exited:
			t.Fatalf("QEMU ended after the machine wrote %q: %v\n%s\n%s", until, exitErr, stderr.String(), read().tail())
		case <-time.After(guestSettle):
		}
	}
	return read()
}

func (o guestOutput) requireNotStarted(t *testing.T) {
	t.Helper()
	if bytes.Contains(o.console, []byte(guestImageStarted)) {
		t.Fatalf("the firmware started an image it has to refuse\n%s", o.tail())
	}
}

// tail is the end of both outputs, for a failure message.
func (o guestOutput) tail() string {
	last := func(b []byte) []byte { return b[max(0, len(b)-1500):] }
	return fmt.Sprintf("console:\n%s\nfirmware:\n%s", last(o.console), last(o.debug))
}

// guestLogDir is where the logs of this test stay after the run. CI keeps the
// logs under the work directory when the suite fails.
func guestLogDir(t *testing.T) string {
	t.Helper()
	work := os.Getenv(envWorkDir)
	if work == "" {
		work = filepath.Join(os.TempDir(), "diskimage-integration")
	}
	dir := filepath.Join(work, "guest-firmware", t.Name())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("make the log directory: %v", err)
	}
	for _, name := range []string{"console.log", "firmware.log"} {
		// The output of an earlier run must not answer for this one.
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			t.Fatalf("remove an old log: %v", err)
		}
	}
	return dir
}

// guestHashTable is the table QEMU writes for an SEV-SNP guest with
// kernel-hashes=on (target/i386/sev.c): the SHA-256 of the command line, the
// initrd and the kernel. With only a kernel passed, the command line is one
// NUL byte and the initrd is empty.
func guestHashTable(t *testing.T, kernel string) []byte {
	t.Helper()
	image, err := os.ReadFile(kernel)
	if err != nil {
		t.Fatalf("read the image: %v", err)
	}
	const headerSize, entrySize = uefi.GUIDSize + 2, uefi.GUIDSize + 2 + sha256.Size
	entries := []struct {
		guid string
		data []byte
	}{
		{"97d02dd8-bd20-4c94-aa78-e7714d36ab2a", []byte{0}},
		{"44baf731-3a2f-4bd7-9af1-41e29169781d", nil},
		{"4de79437-abd2-427f-b835-d5b172d2045b", image},
	}
	table := uefi.MustParseGUID("9438d606-4f22-4cc9-b479-a793d411fd21").Bytes()
	table = binary.LittleEndian.AppendUint16(table, uint16(headerSize+len(entries)*entrySize))
	for _, entry := range entries {
		sum := sha256.Sum256(entry.data)
		table = append(table, uefi.MustParseGUID(entry.guid).Bytes()...)
		table = binary.LittleEndian.AppendUint16(table, entrySize)
		table = append(table, sum[:]...)
	}
	return table
}
