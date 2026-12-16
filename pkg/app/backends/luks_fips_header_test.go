package backends

// FIPS keyslot restrictions (#28) proven on a real LUKS2 header through
// LUKSBackend (row #1692, plan slice 5). FIPS activation is forced by
// running the test again in a child test binary under GODEBUG=fips140=on,
// the same switch `make test-fips` sets (there as fips140=only): neither
// luksFIPSActive nor fips.ResolveKeyslotPolicy is replaced. The PR unit-test
// job runs the parent, so the child runs at PR time too.

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
)

const luksFIPSChildEnv = "GTP_LUKS_FIPS140_CHILD"

// underFIPS140 reports whether the calling top-level test should run its body
// in this process: it does when FIPS is already active (a FIPS kernel, `make
// test-fips`, or the child below). Otherwise it runs the test in a child test
// binary under GODEBUG=fips140=on, fails the parent when the child fails, and
// returns false.
func underFIPS140(t *testing.T) bool {
	t.Helper()
	if os.Getenv(luksFIPSChildEnv) == "1" {
		if !fips140.Enabled() {
			t.Fatal("the FIPS child runs without FIPS 140-3 mode")
		}
		return true
	}
	if luksFIPSActive() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), luksFIPSChildEnv+"=1", "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under GODEBUG=fips140=on: %v\n%s", t.Name(), err, out)
	}
	if bytes.Contains(out, []byte("no tests to run")) || !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("%s under GODEBUG=fips140=on ran nothing:\n%s", t.Name(), out)
	}
	return false
}

// newFIPSTestLUKSBackend is newTestLUKSBackend with a cheap KDF cost but no
// KDF type, so the keyslot's KDF is the one the FIPS policy resolves.
func newFIPSTestLUKSBackend(t testing.TB, opts ...LUKSBackendOption) *LUKSBackend {
	t.Helper()
	b := newTestLUKSBackend(t, opts...)
	b.kdfCost.kdfType = ""
	b.kdfCost.hash = ""
	return b
}

// keyslotKDF reads keyslot slot's KDF back from the header.
func keyslotKDF(t *testing.T, device string, slot int32) *luks2.KDF {
	t.Helper()
	_, meta, err := luks2.ReadHeader(device)
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	ks, ok := meta.Keyslots[strconv.Itoa(int(slot))]
	if !ok || ks == nil || ks.KDF == nil {
		t.Fatalf("keyslot %d not on the volume or has no KDF", slot)
	}
	return ks.KDF
}

// requireApprovedPBKDF2 fails unless keyslot slot is PBKDF2 with a PRF the
// FIPS keyslot policy approves.
func requireApprovedPBKDF2(t *testing.T, device string, slot int32) {
	t.Helper()
	kdf := keyslotKDF(t, device, slot)
	if kdf.Type != fips.KDFPBKDF2 {
		t.Fatalf("keyslot %d KDF = %q, want %q under FIPS", slot, kdf.Type, fips.KDFPBKDF2)
	}
	if err := fips.ValidateKeyslotForMode(kdf.Type, kdf.Hash, true); err != nil {
		t.Fatalf("keyslot %d PRF %q is not FIPS approved: %v", slot, kdf.Hash, err)
	}
}

func TestLUKSBackend_FIPSActive_EnrollPassphraseWritesPBKDF2(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	res, err := newFIPSTestLUKSBackend(t).EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase, NewPassphrase: "fips-passphrase",
	})
	if err != nil {
		t.Fatalf("EnrollPassphrase: %v", err)
	}
	requireApprovedPBKDF2(t, device, res.Slot)
}

func TestLUKSBackend_FIPSActive_EnrollRecoveryWritesPBKDF2(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	res, err := newFIPSTestLUKSBackend(t).EnrollRecovery(context.Background(), &daemon.LUKSEnrollRecoveryRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase,
	})
	if err != nil {
		t.Fatalf("EnrollRecovery: %v", err)
	}
	requireApprovedPBKDF2(t, device, res.Slot)
}

func TestLUKSBackend_FIPSActive_EnrollFIDO2WritesPBKDF2(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	b := newFIPSTestLUKSBackend(t, WithLUKSFIDO2Handler(&stubFIDO2Key{key: []byte("fido2-hmac-secret-derived-key-32")}))
	res, err := b.EnrollFIDO2(context.Background(), &daemon.LUKSEnrollFIDO2Request{
		Device: device, ExistingPassphrase: testLUKSPassphrase, CredentialID: "Y3JlZA",
	})
	if err != nil {
		t.Fatalf("EnrollFIDO2: %v", err)
	}
	requireApprovedPBKDF2(t, device, res.Slot)
}

func TestLUKSBackend_FIPSActive_EnrollTPMWritesPBKDF2(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	b := newFIPSTestLUKSBackend(t, WithLUKSTPMHandler(&stubTPMSealer{
		passphrase: []byte("tpm-sealed-volume-passphrase"),
		token:      []byte(`{"type":"tpm2","tpm2-blob":"YmxvYg","keyslots":[]}`),
	}))
	res, err := b.EnrollTPM(context.Background(), &daemon.LUKSEnrollTPMRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase, Handle: "0x81000001", PCRs: []int32{7},
	})
	if err != nil {
		t.Fatalf("EnrollTPM: %v", err)
	}
	requireApprovedPBKDF2(t, device, res.Slot)
}

// An explicit argon2id keyslot request is refused under FIPS before the
// header is touched.
func TestLUKSBackend_FIPSActive_Argon2RequestRefused(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	before := keyslotIDs(t, device)
	b := newFIPSTestLUKSBackend(t)
	b.kdfCost.kdfType = fips.KDFArgon2id
	_, err := b.EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase, NewPassphrase: "argon2-passphrase",
	})
	if err == nil {
		t.Fatal("an argon2id keyslot was accepted under FIPS")
	}
	if after := keyslotIDs(t, device); len(after) != len(before) {
		t.Fatalf("refused request changed the keyslots: before %v, after %v", before, after)
	}
	if luks2.TestKey(device, []byte("argon2-passphrase")) == nil {
		t.Fatal("the refused passphrase opens the volume")
	}
}

func TestLUKSBackend_FIPSActive_ChangePassphraseKeepsPBKDF2(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	device := newLUKSImage(t)
	b := newFIPSTestLUKSBackend(t)
	res, err := b.EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase, NewPassphrase: "fips-old-passphrase",
	})
	if err != nil {
		t.Fatalf("EnrollPassphrase: %v", err)
	}
	if err := b.ChangePassphrase(context.Background(), &daemon.LUKSChangePassphraseRequest{
		Device: device, Slot: res.Slot, OldPassphrase: "fips-old-passphrase", NewPassphrase: "fips-new-passphrase",
	}); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}
	if err := luks2.TestKey(device, []byte("fips-new-passphrase")); err != nil {
		t.Fatalf("the rotated passphrase does not open the volume: %v", err)
	}
	requireApprovedPBKDF2(t, device, res.Slot)
}

// luksFIPSSeedEnv names the environment variables that hand the FIPS child a
// volume and keyslot the parent wrote: the Go cryptographic module refuses to
// write Argon2 in FIPS 140-3 mode, so the slot cannot be written in the child.
const (
	luksFIPSSeedImageEnv = "GTP_LUKS_FIPS140_SEED_IMAGE"
	luksFIPSSeedSlotEnv  = "GTP_LUKS_FIPS140_SEED_SLOT"
)

// seedLUKSSlotForFIPSChild writes, outside FIPS mode, a volume with one extra
// keyslot opened by passphrase and written with opts, and hands it to the
// FIPS child through the environment. In the child it returns that volume and
// slot. A parent already under FIPS (a FIPS kernel or `make test-fips`)
// cannot write the slot and skips.
func seedLUKSSlotForFIPSChild(t *testing.T, passphrase string, opts *luks2.AddKeyOptions) (string, int32) {
	t.Helper()
	if os.Getenv(luksFIPSChildEnv) == "1" {
		slot, err := strconv.Atoi(os.Getenv(luksFIPSSeedSlotEnv))
		if err != nil {
			t.Fatalf("seed slot from the parent: %v", err)
		}
		return os.Getenv(luksFIPSSeedImageEnv), int32(slot)
	}
	if luksFIPSActive() {
		t.Skip("FIPS is active in this process: a non-approved keyslot cannot be written to test against")
	}
	device := newLUKSImage(t)
	before, err := luks2.ListKeyslots(device)
	if err != nil {
		t.Fatalf("list keyslots: %v", err)
	}
	if err := luks2.AddKey(device, []byte(testLUKSPassphrase), []byte(passphrase), opts); err != nil {
		t.Fatalf("add the %s/%s keyslot: %v", opts.KDFType, opts.Hash, err)
	}
	slot, err := detectNewSlot(device, before)
	if err != nil {
		t.Fatalf("detect new slot: %v", err)
	}
	t.Setenv(luksFIPSSeedImageEnv, device)
	t.Setenv(luksFIPSSeedSlotEnv, strconv.Itoa(slot))
	return device, int32(slot)
}

// requireRotationRefused rotates slot under FIPS and fails unless the backend
// refuses with ErrLUKSRotationKDFNotApproved and leaves the volume image
// byte-for-byte as it was.
func requireRotationRefused(t *testing.T, device string, slot int32, oldPassphrase string) error {
	t.Helper()
	before, err := os.ReadFile(device)
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	err = newFIPSTestLUKSBackend(t).ChangePassphrase(context.Background(), &daemon.LUKSChangePassphraseRequest{
		Device: device, Slot: slot, OldPassphrase: oldPassphrase, NewPassphrase: "fips-rotated-passphrase",
	})
	if !errors.Is(err, ErrLUKSRotationKDFNotApproved) {
		t.Fatalf("ChangePassphrase(slot %d) error = %v, want ErrLUKSRotationKDFNotApproved", slot, err)
	}
	after, readErr := os.ReadFile(device)
	if readErr != nil {
		t.Fatalf("read image: %v", readErr)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused rotation changed the volume")
	}
	return err
}

// TestLUKSBackend_FIPSActive_ChangePassphraseRefusesArgon2Slot: go-luks2
// ChangeKey keeps a slot's KDF, so rotating an argon2id slot under FIPS would
// write another argon2id keyslot (#28). The backend refuses it first.
func TestLUKSBackend_FIPSActive_ChangePassphraseRefusesArgon2Slot(t *testing.T) {
	device, slot := seedLUKSSlotForFIPSChild(t, "argon2-passphrase", &luks2.AddKeyOptions{
		KDFType: "argon2id", Argon2Time: 1, Argon2Memory: 1024, Argon2Parallel: 1,
	})
	if !underFIPS140(t) {
		return
	}
	err := requireRotationRefused(t, device, slot, "argon2-passphrase")
	var notApproved fips.ErrKDFNotApproved
	if !errors.As(err, &notApproved) || notApproved.KDF != fips.KDFArgon2id {
		t.Fatalf("ChangePassphrase error = %v, want a fips.ErrKDFNotApproved naming argon2id", err)
	}
}

// TestLUKSBackend_FIPSActive_ChangePassphraseRefusesSHA1Slot: the slot's KDF
// is PBKDF2, which FIPS approves, but its PRF is SHA-1, which it does not; a
// rotation would select SHA-1 again (#28: no SHA-1 selection).
func TestLUKSBackend_FIPSActive_ChangePassphraseRefusesSHA1Slot(t *testing.T) {
	device, slot := seedLUKSSlotForFIPSChild(t, "sha1-passphrase", &luks2.AddKeyOptions{
		KDFType: "pbkdf2", Hash: "sha1", PBKDFIterTime: 1,
	})
	if kdf := keyslotKDF(t, device, slot); kdf.Type != fips.KDFPBKDF2 || kdf.Hash != fips.HashSHA1 {
		t.Fatalf("seeded keyslot KDF = %s/%s, want pbkdf2/sha1", kdf.Type, kdf.Hash)
	}
	if !underFIPS140(t) {
		return
	}
	err := requireRotationRefused(t, device, slot, "sha1-passphrase")
	var notApproved fips.ErrHashNotApproved
	if !errors.As(err, &notApproved) || notApproved.Hash != fips.HashSHA1 {
		t.Fatalf("ChangePassphrase error = %v, want a fips.ErrHashNotApproved naming sha1", err)
	}
}

// TestLUKSBackend_FIPSActive_ChangePassphraseRefusesUnknownSlot: the policy
// check fails closed; a slot that is not on the volume has no KDF to approve.
func TestLUKSBackend_FIPSActive_ChangePassphraseRefusesUnknownSlot(t *testing.T) {
	if !underFIPS140(t) {
		return
	}
	requireRotationRefused(t, newLUKSImage(t), 7, testLUKSPassphrase)
}

// TestLUKSBackend_FIPSInactive_ChangePassphraseRotatesSHA1Slot: without FIPS
// activation the refusal does not apply, so the FIPS tests above cannot pass
// by refusing every rotation.
func TestLUKSBackend_FIPSInactive_ChangePassphraseRotatesSHA1Slot(t *testing.T) {
	if luksFIPSActive() {
		t.Skip("FIPS is active in this process")
	}
	device := newLUKSImage(t)
	before, err := luks2.ListKeyslots(device)
	if err != nil {
		t.Fatalf("list keyslots: %v", err)
	}
	if err := luks2.AddKey(device, []byte(testLUKSPassphrase), []byte("sha1-passphrase"), &luks2.AddKeyOptions{
		KDFType: "pbkdf2", Hash: "sha1", PBKDFIterTime: 1,
	}); err != nil {
		t.Fatalf("add the pbkdf2/sha1 keyslot: %v", err)
	}
	slot, err := detectNewSlot(device, before)
	if err != nil {
		t.Fatalf("detect new slot: %v", err)
	}
	if err := newTestLUKSBackend(t).ChangePassphrase(context.Background(), &daemon.LUKSChangePassphraseRequest{
		Device: device, Slot: int32(slot), OldPassphrase: "sha1-passphrase", NewPassphrase: "rotated-passphrase",
	}); err != nil {
		t.Fatalf("ChangePassphrase without FIPS: %v", err)
	}
	if err := luks2.TestKey(device, []byte("rotated-passphrase")); err != nil {
		t.Fatalf("the rotated passphrase does not open the volume: %v", err)
	}
}

// Without FIPS activation the go-luks2 default (argon2id) applies, so the
// tests above cannot pass because every keyslot is PBKDF2 anyway.
func TestLUKSBackend_FIPSInactive_LibraryDefault(t *testing.T) {
	// The test asserts the keyslot KDF for whichever FIPS mode this process
	// runs in: an approved PBKDF2 keyslot under FIPS, otherwise the library
	// default argon2id.
	device := newLUKSImage(t)
	res, err := newFIPSTestLUKSBackend(t).EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
		Device: device, ExistingPassphrase: testLUKSPassphrase, NewPassphrase: "default-kdf-passphrase",
	})
	if err != nil {
		t.Fatalf("EnrollPassphrase: %v", err)
	}
	if luksFIPSActive() {
		requireApprovedPBKDF2(t, device, res.Slot)
		return
	}
	if kdf := keyslotKDF(t, device, res.Slot); kdf.Type != fips.KDFArgon2id {
		t.Fatalf("keyslot KDF without FIPS = %q, want the library default %q", kdf.Type, fips.KDFArgon2id)
	}
}
