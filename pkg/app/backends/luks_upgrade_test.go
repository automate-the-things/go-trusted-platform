package backends

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

// fakeStagedImageVerifier stands in for the Authenticode verifier.
type fakeStagedImageVerifier struct {
	verifyErr   error
	cert        *x509.Certificate
	verifiedArg string
}

func (f *fakeStagedImageVerifier) VerifyFile(path string) error {
	f.verifiedArg = path
	return f.verifyErr
}

func (f *fakeStagedImageVerifier) ExtractCertificateFile(string) (*x509.Certificate, error) {
	return f.cert, nil
}

func stagedUpgradeTestCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func stagedImageFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "linux-next.efi")
	if err := os.WriteFile(path, []byte("MZ staged"), 0o600); err != nil {
		t.Fatalf("write staged image: %v", err)
	}
	return path
}

func TestNewStagedUpgrade_RequiresReleaseSigner(t *testing.T) {
	if _, err := NewStagedUpgrade(nil, nil); !errors.Is(err, ErrStagedUpgradeNoSigner) {
		t.Fatalf("NewStagedUpgrade(nil) err = %v, want ErrStagedUpgradeNoSigner", err)
	}
}

func TestStagedUpgrade_VerifyStagedImage(t *testing.T) {
	signer := stagedUpgradeTestCert(t, "release-signer")
	other := stagedUpgradeTestCert(t, "someone-else")

	t.Run("signed by the release signer", func(t *testing.T) {
		path := stagedImageFile(t)
		v := &fakeStagedImageVerifier{cert: signer}
		up, err := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(v))
		if err != nil {
			t.Fatalf("NewStagedUpgrade: %v", err)
		}
		if err := up.VerifyStagedImage(path); err != nil {
			t.Fatalf("VerifyStagedImage: %v", err)
		}
		if v.verifiedArg != path {
			t.Errorf("verifier checked %q, want %q", v.verifiedArg, path)
		}
	})

	t.Run("signed by another certificate", func(t *testing.T) {
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: other}))
		err := up.VerifyStagedImage(stagedImageFile(t))
		if !errors.Is(err, ErrStagedImageRejected) {
			t.Fatalf("err = %v, want ErrStagedImageRejected", err)
		}
		var uerr *uefi.ErrUKIVerify
		if !errors.As(err, &uerr) {
			t.Errorf("err = %v, want it to carry the uefi.ErrUKIVerify cause", err)
		}
	})

	t.Run("bad Authenticode signature", func(t *testing.T) {
		boom := errors.New("digest mismatch")
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{verifyErr: boom, cert: signer}))
		err := up.VerifyStagedImage(stagedImageFile(t))
		if !errors.Is(err, ErrStagedImageRejected) || !errors.Is(err, boom) {
			t.Fatalf("err = %v, want ErrStagedImageRejected wrapping the verifier error", err)
		}
	})

	t.Run("missing image", func(t *testing.T) {
		v := &fakeStagedImageVerifier{cert: signer}
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(v))
		err := up.VerifyStagedImage(filepath.Join(t.TempDir(), "absent.efi"))
		if !errors.Is(err, ErrStagedImageRejected) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want ErrStagedImageRejected wrapping os.ErrNotExist", err)
		}
		if v.verifiedArg != "" {
			t.Errorf("verifier ran on a missing image")
		}
	})

	t.Run("directory is not an image", func(t *testing.T) {
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		if err := up.VerifyStagedImage(t.TempDir()); !errors.Is(err, ErrStagedImageRejected) {
			t.Fatalf("err = %v, want ErrStagedImageRejected", err)
		}
	})

	t.Run("default verifier is Authenticode", func(t *testing.T) {
		up, err := NewStagedUpgrade(signer, nil)
		if err != nil {
			t.Fatalf("NewStagedUpgrade: %v", err)
		}
		// A file with no PE signature is refused by the real verifier.
		if err := up.VerifyStagedImage(stagedImageFile(t)); !errors.Is(err, ErrStagedImageRejected) {
			t.Fatalf("err = %v, want ErrStagedImageRejected for an unsigned image", err)
		}
	})
}

func TestNewStagedUpgradeFromConfig(t *testing.T) {
	t.Run("unset leaves the staged upgrade off", func(t *testing.T) {
		for _, cfg := range []*config.LUKS{nil, {}} {
			up, err := NewStagedUpgradeFromConfig(cfg, nil)
			if err != nil || up != nil {
				t.Fatalf("NewStagedUpgradeFromConfig = %v, %v; want nil, nil", up, err)
			}
		}
	})

	t.Run("configured signer is the one images are verified against", func(t *testing.T) {
		signer := stagedUpgradeTestCert(t, "release-signer")
		path := filepath.Join(t.TempDir(), "release-signer.pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.LUKS{ReleaseSignerCert: path}

		up, err := NewStagedUpgradeFromConfig(cfg, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		if err != nil || up == nil {
			t.Fatalf("NewStagedUpgradeFromConfig = %v, %v", up, err)
		}
		if err := up.VerifyStagedImage(stagedImageFile(t)); err != nil {
			t.Fatalf("image signed by the configured signer: %v", err)
		}

		other := stagedUpgradeTestCert(t, "someone-else")
		up, _ = NewStagedUpgradeFromConfig(cfg, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: other}))
		if err := up.VerifyStagedImage(stagedImageFile(t)); !errors.Is(err, ErrStagedImageRejected) {
			t.Fatalf("image signed by another certificate: err = %v, want ErrStagedImageRejected", err)
		}
	})

	t.Run("unreadable signer fails", func(t *testing.T) {
		cfg := &config.LUKS{ReleaseSignerCert: filepath.Join(t.TempDir(), "absent.pem")}
		up, err := NewStagedUpgradeFromConfig(cfg, nil)
		var rerr *config.ErrReleaseSignerCert
		if up != nil || !errors.As(err, &rerr) {
			t.Fatalf("NewStagedUpgradeFromConfig = %v, %v; want nil, *config.ErrReleaseSignerCert", up, err)
		}
	})
}

func TestLUKSBackend_WithStagedUpgrade(t *testing.T) {
	if got := NewLUKSBackend(nil).StagedUpgrade(); got != nil {
		t.Fatalf("default backend StagedUpgrade() = %v, want nil", got)
	}
	up, err := NewStagedUpgrade(stagedUpgradeTestCert(t, "release-signer"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := NewLUKSBackend(nil, WithLUKSStagedUpgrade(up)).StagedUpgrade(); got != up {
		t.Fatalf("StagedUpgrade() = %v, want the configured one", got)
	}
}

// recordingStagedImageVerifier records the path and the bytes it verified,
// so a test can tell which copy of the image the swap checked.
type recordingStagedImageVerifier struct {
	fakeStagedImageVerifier
	verifiedBytes []byte
}

func (f *recordingStagedImageVerifier) VerifyFile(path string) error {
	f.verifiedArg = path
	f.verifiedBytes, _ = os.ReadFile(path)
	return f.verifyErr
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// TestTPMPolicyRecord_AtomicRewrite: "rewrite the `.tpmpolicy` binding record
// atomically" — a rewrite replaces the whole record, keeps the file mode and
// leaves no temporary file beside it.
func TestTPMPolicyRecord_AtomicRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TPMPolicyRecordName)

	if _, err := ReadTPMPolicyRecord(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadTPMPolicyRecord on a missing record: err = %v, want os.ErrNotExist", err)
	}
	if err := WriteTPMPolicyRecord(path, []byte("record-v1")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := WriteTPMPolicyRecord(path, []byte("record-v2 longer")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	got, err := ReadTPMPolicyRecord(path)
	if err != nil {
		t.Fatalf("ReadTPMPolicyRecord: %v", err)
	}
	if string(got) != "record-v2 longer" {
		t.Fatalf("record = %q, want %q", got, "record-v2 longer")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640 kept across the rewrite", info.Mode().Perm())
	}
	if names := dirEntries(t, dir); len(names) != 1 || names[0] != TPMPolicyRecordName {
		t.Fatalf("directory holds %v, want only %s", names, TPMPolicyRecordName)
	}
	if err := WriteTPMPolicyRecord(path, nil); err == nil {
		t.Fatal("an empty record was written, want a refusal")
	}
}

// TestTPMPolicyRecord_CrashLeavesOldRecord: a rewrite that fails before the
// swap leaves the old record byte-for-byte and no temporary file.
func TestTPMPolicyRecord_CrashLeavesOldRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TPMPolicyRecordName)
	if err := WriteTPMPolicyRecord(path, []byte("old-record")); err != nil {
		t.Fatal(err)
	}

	orig := tpmPolicyRecordRename
	t.Cleanup(func() { tpmPolicyRecordRename = orig })
	tpmPolicyRecordRename = func(string, string) error { return errors.New("power lost") }

	if err := WriteTPMPolicyRecord(path, []byte("new-record")); err == nil {
		t.Fatal("WriteTPMPolicyRecord succeeded with a failing swap")
	}
	got, err := ReadTPMPolicyRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old-record" {
		t.Fatalf("record = %q after a failed rewrite, want the old record", got)
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("directory holds %v after a failed rewrite, want only the record", names)
	}
}

func TestStagedUpgrade_SwapStagedImage(t *testing.T) {
	signer := stagedUpgradeTestCert(t, "release-signer")

	t.Run("signed image replaces the boot image", func(t *testing.T) {
		staged := stagedImageFile(t)
		bootDir := t.TempDir()
		boot := filepath.Join(bootDir, "linux.efi")
		if err := os.WriteFile(boot, []byte("MZ running"), 0o644); err != nil {
			t.Fatal(err)
		}
		v := &recordingStagedImageVerifier{fakeStagedImageVerifier: fakeStagedImageVerifier{cert: signer}}
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(v))

		if err := up.SwapStagedImage(staged, boot); err != nil {
			t.Fatalf("SwapStagedImage: %v", err)
		}
		got, err := os.ReadFile(boot)
		if err != nil || string(got) != "MZ staged" {
			t.Fatalf("boot image = %q, %v; want the staged image", got, err)
		}
		// The copy that is renamed into place is the one verified, so a
		// staged file changed after the check cannot be installed.
		if filepath.Dir(v.verifiedArg) != bootDir || string(v.verifiedBytes) != "MZ staged" {
			t.Errorf("verified %q (%q), want the staged bytes copied beside the boot image", v.verifiedArg, v.verifiedBytes)
		}
		if names := dirEntries(t, bootDir); len(names) != 1 || names[0] != "linux.efi" {
			t.Errorf("boot dir = %v, want only linux.efi", names)
		}
		if info, err := os.Stat(boot); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("boot image mode = %v, %v; want the replaced image's 0644", info.Mode().Perm(), err)
		}
	})

	t.Run("rejected image leaves the boot image", func(t *testing.T) {
		other := stagedUpgradeTestCert(t, "someone-else")
		bootDir := t.TempDir()
		boot := filepath.Join(bootDir, "linux.efi")
		if err := os.WriteFile(boot, []byte("MZ running"), 0o644); err != nil {
			t.Fatal(err)
		}
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: other}))

		err := up.SwapStagedImage(stagedImageFile(t), boot)
		if !errors.Is(err, ErrStagedImageRejected) {
			t.Fatalf("err = %v, want ErrStagedImageRejected", err)
		}
		if got, _ := os.ReadFile(boot); string(got) != "MZ running" {
			t.Errorf("boot image = %q, want it untouched", got)
		}
		if names := dirEntries(t, bootDir); len(names) != 1 {
			t.Errorf("boot dir = %v, want no leftover copy", names)
		}
	})

	t.Run("missing staged image", func(t *testing.T) {
		bootDir := t.TempDir()
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		err := up.SwapStagedImage(filepath.Join(t.TempDir(), "absent.efi"), filepath.Join(bootDir, "linux.efi"))
		if !errors.Is(err, ErrStagedImageRejected) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want ErrStagedImageRejected wrapping os.ErrNotExist", err)
		}
		if names := dirEntries(t, bootDir); len(names) != 0 {
			t.Errorf("boot dir = %v, want empty", names)
		}
	})

	// A vfat ESP refuses chmod: the copy keeps the mode the mount gives it.
	refuseChmod := func(t *testing.T, before func(string)) {
		t.Helper()
		orig := chmodStagedImage
		chmodStagedImage = func(path string, _ os.FileMode) error {
			if before != nil {
				before(path)
			}
			return &os.PathError{Op: "chmod", Path: path, Err: syscall.EPERM}
		}
		t.Cleanup(func() { chmodStagedImage = orig })
	}

	t.Run("filesystem refusing chmod installs a narrower copy", func(t *testing.T) {
		refuseChmod(t, nil)
		bootDir := t.TempDir()
		boot := filepath.Join(bootDir, "linux.efi")
		if err := os.WriteFile(boot, []byte("MZ running"), 0o644); err != nil {
			t.Fatal(err)
		}
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		if err := up.SwapStagedImage(stagedImageFile(t), boot); err != nil {
			t.Fatalf("SwapStagedImage: %v", err)
		}
		if got, _ := os.ReadFile(boot); string(got) != "MZ staged" {
			t.Errorf("boot image = %q, want the staged image", got)
		}
	})

	t.Run("filesystem refusing chmod with a broader mode is refused", func(t *testing.T) {
		refuseChmod(t, func(path string) { _ = os.Chmod(path, 0o666) })
		bootDir := t.TempDir()
		boot := filepath.Join(bootDir, "linux.efi")
		if err := os.WriteFile(boot, []byte("MZ running"), 0o644); err != nil {
			t.Fatal(err)
		}
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		err := up.SwapStagedImage(stagedImageFile(t), boot)
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("err = %v, want the chmod refusal", err)
		}
		if got, _ := os.ReadFile(boot); string(got) != "MZ running" {
			t.Errorf("boot image = %q, want it untouched", got)
		}
		if names := dirEntries(t, bootDir); len(names) != 1 {
			t.Errorf("boot dir = %v, want no leftover copy", names)
		}
	})

	t.Run("new boot image", func(t *testing.T) {
		boot := filepath.Join(t.TempDir(), "linux.efi")
		up, _ := NewStagedUpgrade(signer, nil, WithStagedImageVerifier(&fakeStagedImageVerifier{cert: signer}))
		if err := up.SwapStagedImage(stagedImageFile(t), boot); err != nil {
			t.Fatalf("SwapStagedImage: %v", err)
		}
		if got, _ := os.ReadFile(boot); string(got) != "MZ staged" {
			t.Errorf("boot image = %q, want the staged image", got)
		}
	})
}
