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

// Package avrenroll holds the pieces of row #1095's AVR physical-board
// bench run that need no board and no platformd: the run record
// trusted-firmware#7 receives (RunRecord, Write) and the bench helpers
// (LoadBenchConfig, VerifyChainToCA). Its tests are unit tests (make test,
// through TEST_UNIT_PKGS). It is not an integration suite and proves no
// enrollment: the daemon-backed device-attest-01 order test and the bench
// target come with the go-quicbaas DICE verifier (docs/plans/1095.md).
package avrenroll

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RunRecordSchema is the layout version of run.json. The layout is the
// contract with trusted-firmware's bench lane: a field renamed or removed
// raises the number.
const RunRecordSchema = 2

// File names Write produces in the output directory.
const (
	RunFile   = "run.json"
	ChainFile = "chain.pem"
)

var (
	// ErrChainNotCertificates is returned when the chain is not a sequence of
	// PEM CERTIFICATE blocks only. Any other block (a private key above all)
	// is refused: no key material leaves the bench host in the record.
	ErrChainNotCertificates = errors.New("avrenroll: chain must hold PEM CERTIFICATE blocks only")
	// ErrLeafMismatch is returned when the serial, subject or validity in the
	// record are not those of the chain's first certificate.
	ErrLeafMismatch = errors.New("avrenroll: record does not describe the chain's leaf certificate")
	// ErrInvalidFWHash is returned when fw_hash is not the hex SHA-256 (32
	// bytes) of the board's application flash.
	ErrInvalidFWHash = errors.New("avrenroll: fw_hash must be the hex SHA-256 (32 bytes) of the application flash")
)

// FWHashSize is the decoded length of RunRecord.FWHash: a SHA-256.
const FWHashSize = sha256.Size

// runDirPrefix starts the name of every published run directory; Write
// stages a run under stagingPrefix+runDirPrefix and renames it into place.
const (
	runDirPrefix  = "run-"
	stagingPrefix = ".staging-"
)

// ErrMissingField is returned by Write for a required field left empty.
// Field is the field's run.json key ("chain" for the chain itself).
type ErrMissingField struct {
	Field string
}

// Error implements the error interface.
func (e ErrMissingField) Error() string {
	return fmt.Sprintf("avrenroll: run record field %q is required and empty", e.Field)
}

// RunRecord is the record of one bench enrollment run. Every field but
// RegistryDeviceID is required. AllowNotSecure is written whether true or
// false. No field carries key material.
type RunRecord struct {
	Schema         int    `json:"schema"`
	PlatformCommit string `json:"platform_commit"`
	BoardID        string `json:"board_id"`
	CryptoTier     string `json:"crypto_tier"`
	// DeviceClass is the device profile's MCU device class the board
	// enrolled as (avr for this bench); added in schema 2.
	DeviceClass  string `json:"device_class"`
	DICEDeviceID string `json:"dice_device_id"`
	FWHash       string `json:"fw_hash"`
	// SecurityLevel is the DICE security level the board reported.
	SecurityLevel string `json:"security_level"`
	// AllowNotSecure is the device-attest.allow-not-secure setting the
	// platformd of the run started with.
	AllowNotSecure    bool      `json:"allow_not_secure"`
	OrderURL          string    `json:"acme_order_url"`
	Identifier        string    `json:"identifier"`
	CertificateSerial string    `json:"certificate_serial"`
	Subject           string    `json:"subject"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	// ChainSHA256 is the hex SHA-256 of chain.pem; Write sets it.
	ChainSHA256 string `json:"chain_sha256"`
	// RegistryDeviceID is the device registry's id, when #698's registry
	// lists the device.
	RegistryDeviceID string `json:"registry_device_id,omitempty"`

	// Chain is the issued chain, leaf first, as PEM. Write puts it in
	// chain.pem; it is not a run.json field.
	Chain []byte `json:"-"`
}

// Write checks the record and publishes run.json and chain.pem as one run
// directory under dir, creating dir when absent, and returns the run
// directory's path. A record with an empty required field, a malformed
// fw_hash, a chain holding anything but certificates, or serial, subject and
// validity that are not the leaf's is refused, and nothing is written.
//
// chain.pem is canonical PEM rebuilt from the parsed certificates, so no
// byte of the input outside a certificate reaches the record, and
// chain_sha256 is its hash. Both files are written into a fresh staging
// directory that is renamed to a new run-* directory only after both writes
// succeed: a failed write leaves no partial run, an earlier run is never
// overwritten, and concurrent runs each publish their own directory.
func (r *RunRecord) Write(dir string) (string, error) {
	if err := r.check(); err != nil {
		return "", err
	}
	certs, err := parseChain(r.Chain)
	if err != nil {
		return "", err
	}
	chain := canonicalChain(certs)
	sum := sha256.Sum256(chain)
	out := *r
	out.ChainSHA256 = hex.EncodeToString(sum[:])
	run, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return "", fmt.Errorf("avrenroll: encode %s: %w", RunFile, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("avrenroll: create %s: %w", dir, err)
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	staging, err := os.MkdirTemp(dir, stagingPrefix+runDirPrefix+stamp+"-")
	if err != nil {
		return "", fmt.Errorf("avrenroll: stage run in %s: %w", dir, err)
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o755); err != nil {
		return "", fmt.Errorf("avrenroll: stage run in %s: %w", dir, err)
	}
	if err := writeFile(filepath.Join(staging, ChainFile), chain); err != nil {
		return "", fmt.Errorf("avrenroll: write %s: %w", ChainFile, err)
	}
	if err := writeFile(filepath.Join(staging, RunFile), append(run, '\n')); err != nil {
		return "", fmt.Errorf("avrenroll: write %s: %w", RunFile, err)
	}
	final := filepath.Join(dir, strings.TrimPrefix(filepath.Base(staging), stagingPrefix))
	if err := os.Rename(staging, final); err != nil {
		return "", fmt.Errorf("avrenroll: publish run %s: %w", final, err)
	}
	published = true
	r.ChainSHA256 = out.ChainSHA256
	return final, nil
}

// writeFile writes one file of a staged run. Tests swap it to fail a write.
var writeFile = func(path string, data []byte) error {
	return os.WriteFile(path, data, 0o644)
}

// SetIssued puts the issued chain (leaf first, PEM) in the record and takes
// the certificate serial, subject and validity from its leaf, the same way
// Write checks them. A chain with no certificate, or with any block but
// CERTIFICATE, returns ErrChainNotCertificates and leaves the record as it
// was.
func (r *RunRecord) SetIssued(chain []byte) error {
	leaf, err := parseChainLeaf(chain)
	if err != nil {
		return err
	}
	r.Chain = chain
	r.CertificateSerial = leaf.SerialNumber.String()
	r.Subject = leaf.Subject.String()
	r.NotBefore = leaf.NotBefore
	r.NotAfter = leaf.NotAfter
	return nil
}

// check refuses an incomplete record or one that does not match its chain.
func (r *RunRecord) check() error {
	required := []struct {
		field string
		empty bool
	}{
		{"schema", r.Schema == 0},
		{"platform_commit", r.PlatformCommit == ""},
		{"board_id", r.BoardID == ""},
		{"crypto_tier", r.CryptoTier == ""},
		{"device_class", r.DeviceClass == ""},
		{"dice_device_id", r.DICEDeviceID == ""},
		{"fw_hash", r.FWHash == ""},
		{"security_level", r.SecurityLevel == ""},
		{"acme_order_url", r.OrderURL == ""},
		{"identifier", r.Identifier == ""},
		{"certificate_serial", r.CertificateSerial == ""},
		{"subject", r.Subject == ""},
		{"not_before", r.NotBefore.IsZero()},
		{"not_after", r.NotAfter.IsZero()},
		{"chain", len(bytes.TrimSpace(r.Chain)) == 0},
	}
	for _, f := range required {
		if f.empty {
			return ErrMissingField{Field: f.field}
		}
	}
	if fw, err := hex.DecodeString(r.FWHash); err != nil || len(fw) != FWHashSize {
		return fmt.Errorf("%w: got %q", ErrInvalidFWHash, r.FWHash)
	}

	leaf, err := parseChainLeaf(r.Chain)
	if err != nil {
		return err
	}
	switch {
	case leaf.SerialNumber.String() != r.CertificateSerial:
		return fmt.Errorf("%w: serial %s, leaf %s", ErrLeafMismatch, r.CertificateSerial, leaf.SerialNumber)
	case leaf.Subject.String() != r.Subject:
		return fmt.Errorf("%w: subject %q, leaf %q", ErrLeafMismatch, r.Subject, leaf.Subject)
	case !leaf.NotBefore.Equal(r.NotBefore) || !leaf.NotAfter.Equal(r.NotAfter):
		return fmt.Errorf("%w: validity %s to %s, leaf %s to %s",
			ErrLeafMismatch, r.NotBefore, r.NotAfter, leaf.NotBefore, leaf.NotAfter)
	}
	return nil
}

// parseChainLeaf returns the first certificate of a PEM chain that holds
// CERTIFICATE blocks and nothing else.
func parseChainLeaf(chain []byte) (*x509.Certificate, error) {
	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// parseChain decodes a PEM chain that holds only CERTIFICATE blocks, leaf
// first, and refuses an empty chain, any other block, a block carrying PEM
// headers, and any byte outside the blocks but whitespace (pem.Decode alone
// skips text before a block).
func parseChain(chain []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := bytes.TrimLeft(chain, " \t\r\n")
	for len(rest) != 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("%w: non-PEM data outside the certificates", ErrChainNotCertificates)
		}
		block, next := pem.Decode(rest)
		if block == nil || !sameIgnoringSpace(rest[:len(rest)-len(next)], pem.EncodeToMemory(block)) {
			return nil, fmt.Errorf("%w: malformed PEM block", ErrChainNotCertificates)
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: found a %q block", ErrChainNotCertificates, block.Type)
		}
		if len(block.Headers) != 0 {
			return nil, fmt.Errorf("%w: a CERTIFICATE block carries PEM headers", ErrChainNotCertificates)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrChainNotCertificates, err)
		}
		certs = append(certs, cert)
		rest = bytes.TrimLeft(next, " \t\r\n")
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate", ErrChainNotCertificates)
	}
	return certs, nil
}

// sameIgnoringSpace reports whether a and b differ only in whitespace: the
// bytes pem.Decode consumed against the block it returned, so a skipped
// malformed block or text inside the armour is refused.
func sameIgnoringSpace(a, b []byte) bool {
	return bytes.Equal(bytes.Join(bytes.Fields(a), nil), bytes.Join(bytes.Fields(b), nil))
}

// canonicalChain re-encodes parsed certificates as PEM, leaf first: the
// bytes Write publishes and hashes.
func canonicalChain(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.Bytes()
}
