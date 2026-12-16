// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package avrenroll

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
)

// benchEnv returns a getenv over a fixed map, so the tests never read the
// process environment.
func benchEnv(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func fullBenchEnv(caPath string) map[string]string {
	return map[string]string{
		EnvAVRPort:          "/dev/ttyACM0",
		EnvAVROut:           "/tmp/avr-run",
		EnvACMEDirectoryURL: "https://127.0.0.1:8443/acme/directory",
		EnvACMECACert:       caPath,
	}
}

func TestLoadBenchConfig_ReadsEveryVariable(t *testing.T) {
	cfg, err := LoadBenchConfig(benchEnv(fullBenchEnv("/etc/platform/ca.pem")))
	if err != nil {
		t.Fatalf("LoadBenchConfig: %v", err)
	}
	want := BenchConfig{
		Port:         "/dev/ttyACM0",
		OutDir:       "/tmp/avr-run",
		DirectoryURL: "https://127.0.0.1:8443/acme/directory",
		CACertPath:   "/etc/platform/ca.pem",
	}
	if cfg != want {
		t.Fatalf("config = %+v, want %+v", cfg, want)
	}
}

// A bench run with a variable unset must fail, never skip: a skipped
// hardware target looks green and records nothing.
func TestLoadBenchConfig_RefusesEveryMissingVariable(t *testing.T) {
	for _, name := range []string{EnvAVRPort, EnvAVROut, EnvACMEDirectoryURL, EnvACMECACert} {
		t.Run(name, func(t *testing.T) {
			vars := fullBenchEnv("/etc/platform/ca.pem")
			vars[name] = "  "
			_, err := LoadBenchConfig(benchEnv(vars))
			if !errors.Is(err, ErrBenchNotConfigured) {
				t.Fatalf("err = %v, want ErrBenchNotConfigured", err)
			}
			var missing *ErrMissingVariable
			if !errors.As(err, &missing) || missing.Name != name {
				t.Fatalf("err = %v, want it to name %s", err, name)
			}
		})
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca testCA) issue(t *testing.T, cn string, isCA bool) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(12 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issueLeaf issues a non-CA leaf from ca with the given extended key usages
// (none when ekus is empty).
func (ca testCA) issueLeaf(t *testing.T, cn string, ekus ...x509.ExtKeyUsage) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(12 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// csrFor returns a parsed CSR over key, as the board builds it.
func csrFor(t *testing.T, key *ecdsa.PrivateKey) *x509.CertificateRequest {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "avr-board-01"},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	return csr
}

func writeCA(t *testing.T, pemBytes []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return path
}

func TestVerifyChainToCA_AcceptsLeafAndIntermediate(t *testing.T) {
	root := newTestCA(t, "platform root")
	inter := root.issue(t, "platform issuing", true)
	leaf := inter.issue(t, "avr-board-01", false)
	chain := append(append([]byte{}, leaf.pem...), inter.pem...)

	got, err := VerifyChainToCA(chain, writeCA(t, root.pem), csrFor(t, leaf.key))
	if err != nil {
		t.Fatalf("VerifyChainToCA: %v", err)
	}
	if !got.Equal(leaf.cert) {
		t.Fatalf("returned %q, want the leaf", got.Subject.CommonName)
	}
}

func TestVerifyChainToCA_RefusesAnotherCA(t *testing.T) {
	root := newTestCA(t, "platform root")
	other := newTestCA(t, "other root")
	leaf := root.issue(t, "avr-board-01", false)

	_, err := VerifyChainToCA(leaf.pem, writeCA(t, other.pem), csrFor(t, leaf.key))
	if !errors.Is(err, ErrChainUntrusted) {
		t.Fatalf("err = %v, want ErrChainUntrusted", err)
	}
}

func TestVerifyChainToCA_RefusesKeyMaterial(t *testing.T) {
	root := newTestCA(t, "platform root")
	leaf := root.issue(t, "avr-board-01", false)
	der, err := x509.MarshalECPrivateKey(leaf.key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	chain := append(append([]byte{}, leaf.pem...), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)

	_, err = VerifyChainToCA(chain, writeCA(t, root.pem), csrFor(t, leaf.key))
	if !errors.Is(err, ErrChainNotCertificates) {
		t.Fatalf("err = %v, want ErrChainNotCertificates", err)
	}
}

func TestVerifyChainToCA_RefusesUnreadableCA(t *testing.T) {
	root := newTestCA(t, "platform root")
	leaf := root.issue(t, "avr-board-01", false)

	if _, err := VerifyChainToCA(leaf.pem, filepath.Join(t.TempDir(), "absent.pem"), nil); !errors.Is(err, ErrBenchNotConfigured) {
		t.Fatalf("absent CA: err = %v, want ErrBenchNotConfigured", err)
	}
	if _, err := VerifyChainToCA(leaf.pem, writeCA(t, []byte("not pem")), nil); !errors.Is(err, ErrBenchNotConfigured) {
		t.Fatalf("garbage CA: err = %v, want ErrBenchNotConfigured", err)
	}
}

func TestVerifyChainToCA_RefusesALeafThatIsNotADeviceIdentity(t *testing.T) {
	root := newTestCA(t, "platform root")
	inter := root.issue(t, "platform issuing", true)
	serverOnly := root.issueLeaf(t, "avr-board-01", x509.ExtKeyUsageServerAuth)
	noEKU := root.issueLeaf(t, "avr-board-01")

	cases := map[string]struct {
		chain []byte
		key   *ecdsa.PrivateKey
	}{
		"server-auth only":         {serverOnly.pem, serverOnly.key},
		"no extended key usage":    {noEKU.pem, noEKU.key},
		"the platform CA itself":   {root.pem, root.key},
		"an intermediate CA first": {append(append([]byte{}, inter.pem...), root.pem...), inter.key},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyChainToCA(tc.chain, writeCA(t, root.pem), csrFor(t, tc.key))
			if !errors.Is(err, ErrLeafNotDeviceIdentity) {
				t.Fatalf("err = %v, want ErrLeafNotDeviceIdentity", err)
			}
		})
	}
}

func TestVerifyChainToCA_RefusesALeafNotOverTheCSRKey(t *testing.T) {
	root := newTestCA(t, "platform root")
	leaf := root.issue(t, "avr-board-01", false)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	if _, err := VerifyChainToCA(leaf.pem, writeCA(t, root.pem), csrFor(t, stranger)); !errors.Is(err, ErrLeafKeyMismatch) {
		t.Fatalf("another key's CSR: err = %v, want ErrLeafKeyMismatch", err)
	}
	if _, err := VerifyChainToCA(leaf.pem, writeCA(t, root.pem), nil); !errors.Is(err, ErrLeafKeyMismatch) {
		t.Fatalf("no CSR: err = %v, want ErrLeafKeyMismatch", err)
	}
}
