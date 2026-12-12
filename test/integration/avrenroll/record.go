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

// Package avrenroll holds the AVR physical-board enrollment suite of row
// #1095: the ACME device-attest-01 run against a board on a bench host, and
// the run record trusted-firmware#7 receives from it.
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

// Write checks the record and writes run.json and chain.pem into dir,
// creating dir when absent. A record with an empty required field, a chain
// holding anything but certificates, or serial, subject and validity that
// are not the leaf's is refused, and nothing is written.
func (r *RunRecord) Write(dir string) error {
	if err := r.check(); err != nil {
		return err
	}
	sum := sha256.Sum256(r.Chain)
	out := *r
	out.ChainSHA256 = hex.EncodeToString(sum[:])
	run, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return fmt.Errorf("avrenroll: encode %s: %w", RunFile, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("avrenroll: create %s: %w", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, ChainFile), r.Chain, 0o644); err != nil {
		return fmt.Errorf("avrenroll: write %s: %w", ChainFile, err)
	}
	if err := os.WriteFile(filepath.Join(dir, RunFile), append(run, '\n'), 0o644); err != nil {
		return fmt.Errorf("avrenroll: write %s: %w", RunFile, err)
	}
	r.ChainSHA256 = out.ChainSHA256
	return nil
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
// first, and refuses an empty chain or any other block.
func parseChain(chain []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := chain
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) != 0 {
				return nil, fmt.Errorf("%w: trailing non-PEM data", ErrChainNotCertificates)
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: found a %q block", ErrChainNotCertificates, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrChainNotCertificates, err)
		}
		certs = append(certs, cert)
		rest = next
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate", ErrChainNotCertificates)
	}
	return certs, nil
}
