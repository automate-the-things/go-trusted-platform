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

//go:build integration

package avrenroll

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/acme"
)

// The bench host's parameters. The board's serial path and the record's
// output directory are the TP_HW_AVR_* variables of the hardware tier; the
// ACME directory and the platform CA are the ones the ACME suite reads.
const (
	EnvAVRPort          = "TP_HW_AVR_PORT"
	EnvAVROut           = "TP_HW_AVR_OUT"
	EnvACMEDirectoryURL = acme.EnvACMEDirectoryURL
	EnvACMECACert       = acme.EnvACMECACert
)

var (
	// ErrBenchNotConfigured is returned when the bench run lacks a
	// parameter it needs. The hardware test fails on it, never skips: a
	// skipped bench target looks green and records nothing.
	ErrBenchNotConfigured = errors.New("avrenroll: bench run not configured")

	// ErrChainUntrusted is returned when the issued chain does not verify
	// to the platform CA.
	ErrChainUntrusted = errors.New("avrenroll: issued chain does not verify to the platform CA")
)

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
// CERTIFICATE blocks, as the run record requires.
func VerifyChainToCA(chain []byte, caPath string) (*x509.Certificate, error) {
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
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrChainUntrusted, err)
	}
	return leaf, nil
}
