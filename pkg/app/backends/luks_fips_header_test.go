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
