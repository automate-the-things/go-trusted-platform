package diskimage

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/secureboot/secureboottest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

const (
	testSetURL  = "http://192.0.2.10:8080/data/media/aarch64-virt"
	testConsole = "console=ttyAMA0,115200"
)

// disklessUKIOptions are the options of an image made from small made-up boot
// parts, signed by the returned certificate's key.
func disklessUKIOptions(t *testing.T) (DisklessUKIOptions, *x509.Certificate) {
	t.Helper()
	dir := t.TempDir()
	for file, content := range map[string][]byte{
		disklessKernelFile:    authenticodetest.MinimalPE(authenticodetest.MachineARM64),
		disklessInitramfsFile: []byte("initramfs"),
		disklessStubFile:      authenticodetest.StubPE(authenticodetest.MachineARM64),
		disklessReleaseFile:   []byte("ID=test\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, file), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	parts, err := disklessBootPartsIn(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, cert := secureboottest.KeyPair(t, "test DB")
	signer, err := authenticode.NewCryptoSigner(context.Background(), key, cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	return DisklessUKIOptions{
		Boot: parts,
		Manifest: disklessroot.Manifest{
			Version:    disklessroot.ManifestVersion,
			RootHash:   testVerityRootHash,
			Salt:       testSalt,
			RootFSSize: 2 * disklessroot.BlockSize,
			VeritySize: disklessroot.BlockSize,
		},
		BaseURL:      testSetURL,
		ConsoleArgs:  testConsole,
		Architecture: uki.ArchAArch64,
		Signer:       signer,
		Output:       filepath.Join(t.TempDir(), DisklessUKIFile),
	}, cert
}

// buildDisklessUKI makes the image and parses it back.
func buildDisklessUKI(t *testing.T, opts DisklessUKIOptions) *uki.UKI {
	t.Helper()
	if err := BuildDisklessUKI(opts); err != nil {
		t.Fatal(err)
	}
	image, err := uki.NewParser(nil).ParseFile(opts.Output)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

// assertSignedBy fails unless the PE at path verifies and cert signed it.
func assertSignedBy(t *testing.T, path string, cert *x509.Certificate) {
	t.Helper()
	verifier := authenticode.NewVerifier(context.Background(), nil)
	if err := verifier.VerifyFile(path); err != nil {
		t.Fatalf("%s does not verify: %v", filepath.Base(path), err)
	}
	signer, err := verifier.ExtractCertificateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !signer.Equal(cert) {
		t.Errorf("%s is signed by %s, want the DB key", filepath.Base(path), signer.Subject)
	}
}

func TestDisklessUKI_CommandLineHoldsTheVerifiedRoot(t *testing.T) {
	t.Parallel()
	opts, _ := disklessUKIOptions(t)
	image := buildDisklessUKI(t, opts)

	params, diskless, err := disklessroot.ParamsFromCmdline(image.Cmdline)
	if err != nil || !diskless {
		t.Fatalf("command line %q: diskless = %v, err = %v", image.Cmdline, diskless, err)
	}
	want := disklessroot.BootParams{
		BootImage:  disklessroot.BootImageNetwork,
		RootFSURL:  testSetURL + "/" + disklessroot.RootFSFile,
		VerityURL:  testSetURL + "/" + disklessroot.VerityFile,
		RootHash:   opts.Manifest.RootHash,
		Salt:       opts.Manifest.Salt,
		RootFSSize: opts.Manifest.RootFSSize,
		VeritySize: opts.Manifest.VeritySize,
	}
	if params != want {
		t.Errorf("params = %+v, want %+v", params, want)
	}
	if !slices.Contains(strings.Fields(image.Cmdline), testConsole) {
		t.Errorf("command line %q lacks %q", image.Cmdline, testConsole)
	}

	// The command line is the only place: the parts go in as they are.
	initramfs, err := io.ReadAll(image.Initramfs)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(bytes.TrimRight(initramfs, "\x00")); got != "initramfs" {
		t.Errorf("initramfs = %q", got)
	}
	data, err := os.ReadFile(opts.Output)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte(testVerityRootHash)); n != 1 {
		t.Errorf("the image states the root hash %d times, want once", n)
	}

	for name, change := range map[string]func(*DisklessUKIOptions){
		"a second root hash in the console arguments": func(o *DisklessUKIOptions) {
			o.ConsoleArgs += " " + disklessroot.ParamRootHash + "=" + testVerityRootHash
		},
		"an address that holds an argument": func(o *DisklessUKIOptions) { o.BaseURL += "/x init=/bin/sh" },
		"no address":                        func(o *DisklessUKIOptions) { o.BaseURL = "" },
		"no root hash":                      func(o *DisklessUKIOptions) { o.Manifest.RootHash = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opts
			bad.Output = filepath.Join(t.TempDir(), DisklessUKIFile)
			change(&bad)
			var refused *DisklessUKIError
			if err := BuildDisklessUKI(bad); !errors.As(err, &refused) {
				t.Fatalf("err = %v, want a DisklessUKIError", err)
			}
			if _, err := os.Stat(bad.Output); !os.IsNotExist(err) {
				t.Errorf("a refused image was written: %v", err)
			}
		})
	}
}

func TestDisklessUKI_SignedByTheDBKey(t *testing.T) {
	t.Parallel()
	opts, cert := disklessUKIOptions(t)
	buildDisklessUKI(t, opts)
	assertSignedBy(t, opts.Output, cert)

	entries, err := os.ReadDir(filepath.Dir(opts.Output))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the output directory holds %v, want the image alone", entries)
	}
}

func TestDisklessUKI_KernelInsideIsSigned(t *testing.T) {
	t.Parallel()
	opts, cert := disklessUKIOptions(t)
	image := buildDisklessUKI(t, opts)
	kernel, err := io.ReadAll(image.Kernel)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kernel.efi")
	if err := os.WriteFile(path, kernel, 0o644); err != nil {
		t.Fatal(err)
	}
	assertSignedBy(t, path, cert)
}

func TestDisklessUKI_NoSignerRefused(t *testing.T) {
	t.Parallel()
	opts, _ := disklessUKIOptions(t)
	opts.Signer = nil
	var unsigned *DisklessUKISignerError
	if err := BuildDisklessUKI(opts); !errors.As(err, &unsigned) {
		t.Fatalf("err = %v, want a DisklessUKISignerError", err)
	}
	if _, err := os.Stat(opts.Output); !os.IsNotExist(err) {
		t.Errorf("an unsigned image was written: %v", err)
	}

	// Media staged without Secure Boot has no signer to give.
	unsigned = nil
	if err := (&StagedMedia{}).BuildDisklessUKI(&DisklessRoot{Boot: opts.Boot, Manifest: opts.Manifest}, testSetURL, testConsole, opts.Output); !errors.As(err, &unsigned) {
		t.Fatalf("err = %v, want a DisklessUKISignerError", err)
	}
}
