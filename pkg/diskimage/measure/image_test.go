package measure

import (
	"bytes"
	"crypto"
	_ "crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// testUKI is a UKI with a .cmdline, an .initrd and, last, a .linux section
// that holds testPE(1) as the kernel.
func testUKI(cmdline string) (uki, kernel []byte) {
	kernel = testPE(1)
	uki = ukiFixture(".cmdline", ".initrd", ".linux")
	raw := sectionRaw(uki, 0)
	copy(raw, make([]byte, len(raw)))
	copy(raw, cmdline)
	binary.LittleEndian.PutUint32(sectionEntry(uki, 0)[8:], uint32(len(cmdline)))
	linuxAt := binary.LittleEndian.Uint32(sectionEntry(uki, 2)[20:])
	uki = append(uki[:linuxAt:linuxAt], kernel...)
	e := sectionEntry(uki, 2)
	binary.LittleEndian.PutUint32(e[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(e[16:], uint32(len(kernel)))
	return uki, kernel
}

func testImage() (Image, []byte) {
	uki, kernel := testUKI("root=/dev/mapper/root ro")
	return Image{
		UBoot:      []byte("\x00" + testUBootVersion + "\x00"),
		UKI:        uki,
		SecureBoot: SecureBootVariables{PK: []byte("pk"), KEK: []byte("kek"), DB: []byte("db")},
		Authority:  SignatureData(NewGUID(1, 2, 3, [8]byte{4}), []byte("db certificate")),
	}, kernel
}

func TestStubLoadOptions(t *testing.T) {
	if got := StubLoadOptions(nil); got != nil {
		t.Fatalf("no .cmdline: %x, want none", got)
	}
	want := []byte{'r', 0, 'o', 0, ' ', 0, 0xe9, 0, 0, 0}
	if got := StubLoadOptions([]byte("ro é\x00\x00padding")); !bytes.Equal(got, want) {
		t.Fatalf("load options %x, want %x", got, want)
	}
}

func TestPredict(t *testing.T) {
	img, kernel := testImage()
	banks, err := Predict(img, crypto.SHA256, crypto.SHA384, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if len(banks) != 2 || banks[0].Hash != crypto.SHA256 || banks[1].Hash != crypto.SHA384 {
		t.Fatalf("banks %+v, want sha256 then sha384, once each", banks)
	}
	initrd := bytes.Repeat([]byte{0x11}, 0x200)
	options := StubLoadOptions([]byte("root=/dev/mapper/root ro"))
	for _, bank := range banks {
		h := bank.Hash
		pcr0, _ := PredictPCR0(h, testUBootVersion)
		pcr4, _ := PredictPCR4(h, img.UKI, kernel)
		pcr7, _ := PredictPCR7(h, img.SecureBoot, img.Authority)
		pcr9, _ := PredictPCR9(h, options, initrd)
		pcr11, _ := PredictPCR11(h, img.UKI)
		want := map[int][]byte{0: pcr0, 4: pcr4, 7: pcr7, 9: pcr9, 11: pcr11}
		if len(bank.PCRs) != len(ManifestPCRs) {
			t.Fatalf("%v: PCRs %v, want %v", h, bank.PCRs, ManifestPCRs)
		}
		for _, pcr := range ManifestPCRs {
			if got := bank.PCRs[pcr]; !bytes.Equal(got, want[pcr]) || len(got) != h.Size() {
				t.Errorf("%v PCR %d %x, want %x", h, pcr, got, want[pcr])
			}
		}
	}

	defaulted, err := Predict(img)
	if err != nil {
		t.Fatal(err)
	}
	if len(defaulted) != 1 || defaulted[0].Hash != crypto.SHA256 || !bytes.Equal(defaulted[0].PCRs[4], banks[0].PCRs[4]) {
		t.Fatalf("no bank given: %+v, want sha256", defaulted)
	}
}

// Register 11 is what systemd-stub extends from the UKI: for each section, in
// the stub's order and not the file's, the name with its NUL and then the
// contents. The expected value is computed here from the fixture's bytes, so
// it does not depend on PredictPCR11.
func TestPredict_StatesRegister11(t *testing.T) {
	const cmdline = "root=/dev/mapper/root ro"
	img, kernel := testImage()
	events := [][]byte{
		[]byte(".linux\x00"), kernel,
		[]byte(".cmdline\x00"), []byte(cmdline),
		[]byte(".initrd\x00"), bytes.Repeat([]byte{0x11}, 0x200),
	}
	banks, err := Predict(img, crypto.SHA256, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	for _, bank := range banks {
		want := make([]byte, bank.Hash.Size())
		for _, event := range events {
			d := bank.Hash.New()
			d.Write(event)
			w := bank.Hash.New()
			w.Write(want)
			w.Write(d.Sum(nil))
			want = w.Sum(nil)
		}
		if got := bank.PCRs[11]; !bytes.Equal(got, want) {
			t.Errorf("%v register 11 is %x, want %x", bank.Hash, got, want)
		}
	}

	other := img
	other.UKI, _ = testUKI(cmdline + " quiet")
	changed, err := Predict(other)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(changed[0].PCRs[11], banks[0].PCRs[11]) {
		t.Error("another command line gives the same register 11")
	}

	// The stub chooses among .dtbauto sections at boot, so the image does not
	// determine register 11 and gets no manifest.
	img.UKI = ukiFixture(".cmdline", ".initrd", ".dtbauto", ".linux")
	entry := sectionEntry(img.UKI, 3)
	linuxAt := binary.LittleEndian.Uint32(entry[20:])
	binary.LittleEndian.PutUint32(entry[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(entry[16:], uint32(len(kernel)))
	img.UKI = append(img.UKI[:linuxAt:linuxAt], kernel...)
	var malformed *MalformedImageError
	if got, err := Predict(img); !errors.As(err, &malformed) || !strings.Contains(err.Error(), ".dtbauto") || got != nil {
		t.Fatalf("a UKI with a .dtbauto section: banks %+v, err %v, want a MalformedImageError that names it", got, err)
	}
}

func TestPredictRefusesMissingInputs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*Image)
		pcr   int
		input string
	}{
		{"no .initrd", func(img *Image) { copy(sectionEntry(img.UKI, 1)[0:8], ".rodata\x00") }, 9, "the UKI's .initrd section"},
		{"no .linux", func(img *Image) { copy(sectionEntry(img.UKI, 2)[0:8], ".rodata\x00") }, 4, "the UKI's .linux section"},
		{"no authority", func(img *Image) { img.Authority = nil }, 7, "authority"},
		{"no db", func(img *Image) { img.SecureBoot.DB = nil }, 7, "db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img, _ := testImage()
			tc.edit(&img)
			var me *MissingInputError
			if _, err := Predict(img); !errors.As(err, &me) || me.PCR != tc.pcr || me.Input != tc.input {
				t.Fatalf("err %v, want PCR %d missing %q", err, tc.pcr, tc.input)
			}
		})
	}
	img, _ := testImage()
	img.UBoot = []byte("no version here")
	var mal *MalformedImageError
	if _, err := Predict(img); !errors.As(err, &mal) {
		t.Fatalf("a U-Boot without a version: err %v", err)
	}
	img, _ = testImage()
	var unsupported *UnsupportedBankError
	if _, err := Predict(img, crypto.Hash(0)); !errors.As(err, &unsupported) {
		t.Fatalf("an unknown bank: err %v", err)
	}
}
