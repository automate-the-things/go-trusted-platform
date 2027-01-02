package measure

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
)

// seedTrustImage is testImage with a UKI whose command line pins a new seed
// trust key, as the installer writes it.
func seedTrustImage(t *testing.T) Image {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := seedtrust.DigestOfSPKI(crypto.SHA384, spki)
	if err != nil {
		t.Fatal(err)
	}
	cmdline := "root=/dev/mapper/root ro " + seedtrust.Pin{digest}.Arg()
	img, _ := testImage()
	img.UKI, _ = testUKI(cmdline)
	if !bytes.Contains(img.UKI, []byte(cmdline)) {
		t.Fatalf("the UKI does not hold the command line %q", cmdline)
	}
	return img
}

// TestPredictSeedTrustKeyChangesPCR9: the seed trust key is part of the
// predicted measurement. Two images that differ only in the key differ in the
// PCRs that measure the UKI and its command line, and in no other.
func TestPredictSeedTrustKeyChangesPCR9(t *testing.T) {
	hashes := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	a, err := Predict(seedTrustImage(t), hashes...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Predict(seedTrustImage(t), hashes...)
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range hashes {
		for pcr, differs := range map[int]bool{0: false, 4: true, 7: false, 9: true} {
			va, vb := a[i].PCRs[pcr], b[i].PCRs[pcr]
			if len(va) != h.Size() || len(vb) != h.Size() {
				t.Fatalf("%v PCR %d: %x and %x, want two digests", h, pcr, va, vb)
			}
			if got := !bytes.Equal(va, vb); got != differs {
				t.Errorf("%v PCR %d differs between the two keys: %v, want %v", h, pcr, got, differs)
			}
		}
	}
}

// TestCheckManifestEventLogRefusesOtherSeedTrustKey: the signed manifest of
// an image with key A accepts the boot of that image and refuses the boot of
// the same image with key B.
func TestCheckManifestEventLogRefusesOtherSeedTrustKey(t *testing.T) {
	hashes := []crypto.Hash{crypto.SHA256, crypto.SHA384}
	digest := sha256.Sum256([]byte("factory image"))
	keyA, keyB := seedTrustImage(t), seedTrustImage(t)
	signed, pki := signedImageManifest(t, keyA, digest[:], hashes...)

	if _, err := CheckManifestEventLog(signed, digest[:], pki.roots, signedAt, imageLog(t, keyA, hashes...)); err != nil {
		t.Fatalf("the boot with the manifest's own key: %v", err)
	}

	_, err := CheckManifestEventLog(signed, digest[:], pki.roots, signedAt, imageLog(t, keyB, hashes...))
	if err == nil {
		t.Fatal("the boot with another seed trust key matches the manifest")
	}
	got := map[crypto.Hash]map[int]bool{crypto.SHA256: {}, crypto.SHA384: {}}
	for _, pm := range mismatches(t, err) {
		got[pm.Hash][pm.PCR] = true
	}
	for _, h := range hashes {
		if !got[h][4] || !got[h][9] || got[h][0] || got[h][7] {
			t.Errorf("%v mismatches %v, want PCR 4 and 9 and not 0 or 7 (err %v)", h, got[h], err)
		}
	}
}
