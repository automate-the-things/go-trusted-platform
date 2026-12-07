package backends

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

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
