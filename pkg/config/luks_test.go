package config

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
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func writeReleaseSignerPEM(t *testing.T, cn string) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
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
	path := filepath.Join(t.TempDir(), "release-signer.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write pem: %v", err)
	}
	return path, cert
}

func TestLUKS_DecodesReleaseSignerCert(t *testing.T) {
	doc := []byte("luks:\n  release-signer-cert: /etc/platform/release-signer.pem\n")
	if err := CheckYAMLSection(doc, "luks", &LUKS{}); err != nil {
		t.Fatalf("CheckYAMLSection: %v", err)
	}
	var cfg struct {
		LUKS *LUKS `yaml:"luks"`
	}
	if err := yaml.Unmarshal(doc, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfg.LUKS == nil || cfg.LUKS.ReleaseSignerCert != "/etc/platform/release-signer.pem" {
		t.Fatalf("release-signer-cert = %+v, want the configured path", cfg.LUKS)
	}
}

func TestLUKS_LoadReleaseSigner(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		for _, c := range []*LUKS{nil, {}} {
			cert, err := c.LoadReleaseSigner()
			if err != nil || cert != nil {
				t.Fatalf("LoadReleaseSigner() = %v, %v; want nil, nil", cert, err)
			}
		}
	})

	t.Run("PEM certificate", func(t *testing.T) {
		path, want := writeReleaseSignerPEM(t, "release-signer")
		cert, err := (&LUKS{ReleaseSignerCert: path}).LoadReleaseSigner()
		if err != nil {
			t.Fatalf("LoadReleaseSigner: %v", err)
		}
		if !cert.Equal(want) {
			t.Fatalf("loaded %q, want %q", cert.Subject.CommonName, want.Subject.CommonName)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "absent.pem")
		_, err := (&LUKS{ReleaseSignerCert: path}).LoadReleaseSigner()
		var rerr *ErrReleaseSignerCert
		if !errors.As(err, &rerr) || rerr.Path != path || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want *ErrReleaseSignerCert for %s wrapping os.ErrNotExist", err, path)
		}
	})

	t.Run("not a certificate", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "junk.pem")
		if err := os.WriteFile(path, []byte("not a pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := (&LUKS{ReleaseSignerCert: path}).LoadReleaseSigner()
		var rerr *ErrReleaseSignerCert
		if !errors.As(err, &rerr) {
			t.Fatalf("err = %v, want *ErrReleaseSignerCert", err)
		}
	})
}
