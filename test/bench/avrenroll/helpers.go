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
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// The bench host's parameters. The board's serial path and the record's
// output directory are the TP_HW_AVR_* variables of the hardware tier; the
// ACME directory and the platform CA use the variable names the ACME
// integration suite reads (test/integration/acme).
const (
	EnvAVRPort          = "TP_HW_AVR_PORT"
	EnvAVROut           = "TP_HW_AVR_OUT"
	EnvACMEDirectoryURL = "ACME_DIRECTORY_URL"
	EnvACMECACert       = "ACME_CA_CERT"
)

var (
	// ErrBenchNotConfigured is returned when the bench run lacks a
	// parameter it needs. The hardware test fails on it, never skips: a
	// skipped bench target looks green and records nothing.
	ErrBenchNotConfigured = errors.New("avrenroll: bench run not configured")

	// ErrChainUntrusted is returned when the issued chain does not verify
	// to the platform CA.
	ErrChainUntrusted = errors.New("avrenroll: issued chain does not verify to the platform CA")

	// ErrLeafNotDeviceIdentity is returned when the chain's first
	// certificate cannot be the board's mTLS identity: it is a CA (the
	// platform CA itself included) or is not valid for client
	// authentication.
	ErrLeafNotDeviceIdentity = errors.New("avrenroll: issued leaf is not a client-auth device certificate")

	// ErrLeafKeyMismatch is returned when the leaf's public key is not the
	// one in the board-built CSR, or no CSR is given.
	ErrLeafKeyMismatch = errors.New("avrenroll: issued leaf does not certify the board-built CSR's key")
)

// publicKeyEqual is the Equal method every crypto/x509 public key type has.
type publicKeyEqual interface {
	Equal(crypto.PublicKey) bool
}

// ErrMissingVariable names the unset bench variable. It wraps
// ErrBenchNotConfigured.
type ErrMissingVariable struct {
	Name string
}

func (e *ErrMissingVariable) Error() string {
	return fmt.Sprintf("%v: %s is empty", ErrBenchNotConfigured, e.Name)
}

func (e *ErrMissingVariable) Unwrap() error { return ErrBenchNotConfigured }

// BenchConfig is what a bench run of TestHardwareAVREnrollment needs from
// its environment.
type BenchConfig struct {
	// Port is the serial path of the board.
	Port string
	// OutDir is where the run record (run.json, chain.pem) is written.
	OutDir string
	// DirectoryURL is the ACME directory of the bench host's platformd.
	DirectoryURL string
	// CACertPath is the PEM file of the platform CA the chain must verify to.
	CACertPath string
}

// LoadBenchConfig reads the bench parameters through getenv (os.Getenv in
// the hardware test) and refuses any that is empty or blank.
func LoadBenchConfig(getenv func(string) string) (BenchConfig, error) {
	var cfg BenchConfig
	for _, v := range []struct {
		name string
		dst  *string
	}{
		{EnvAVRPort, &cfg.Port},
		{EnvAVROut, &cfg.OutDir},
		{EnvACMEDirectoryURL, &cfg.DirectoryURL},
		{EnvACMECACert, &cfg.CACertPath},
	} {
		val := strings.TrimSpace(getenv(v.name))
		if val == "" {
			return BenchConfig{}, &ErrMissingVariable{Name: v.name}
		}
		*v.dst = val
	}
	return cfg, nil
}

// VerifyChainToCA verifies a PEM chain (leaf first, then intermediates) to
// the platform CA in caPath and returns the leaf. The chain may hold only
// CERTIFICATE blocks, as the run record requires. The leaf must be able to
// serve as the board's mTLS identity: not a CA, not one of the platform CA
// certificates, carrying the client-auth extended key usage, and certifying
// the public key of csr, the CSR the board built.
func VerifyChainToCA(chain []byte, caPath string, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read platform CA: %v", ErrBenchNotConfigured, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: %s holds no certificate", ErrBenchNotConfigured, caPath)
	}

	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]
	if err := checkDeviceLeaf(leaf, caPEM); err != nil {
		return nil, err
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrChainUntrusted, err)
	}
	if csr == nil {
		return nil, fmt.Errorf("%w: no CSR to compare", ErrLeafKeyMismatch)
	}
	pub, ok := leaf.PublicKey.(publicKeyEqual)
	if !ok || !pub.Equal(csr.PublicKey) {
		return nil, ErrLeafKeyMismatch
	}
	return leaf, nil
}

// checkDeviceLeaf refuses a leaf that is a CA, is one of the platform CA
// certificates in caPEM, or does not name client authentication among its
// extended key usages (a leaf with no extended key usage is refused too:
// crypto/x509 would treat it as valid for any).
func checkDeviceLeaf(leaf *x509.Certificate, caPEM []byte) error {
	if leaf.IsCA {
		return fmt.Errorf("%w: the leaf is a CA certificate", ErrLeafNotDeviceIdentity)
	}
	for rest := caPEM; ; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if bytes.Equal(block.Bytes, leaf.Raw) {
			return fmt.Errorf("%w: the leaf is a platform CA certificate", ErrLeafNotDeviceIdentity)
		}
		rest = next
	}
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			return nil
		}
	}
	return fmt.Errorf("%w: no client-auth extended key usage", ErrLeafNotDeviceIdentity)
}
