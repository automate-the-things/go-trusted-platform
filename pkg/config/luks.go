package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// LUKS is platformd's `luks` configuration section.
type LUKS struct {
	// ReleaseSignerCert is the path of the PEM certificate a staged
	// kernel/UKI image must be signed by (SPEC luks row: staged upgrade).
	// Empty leaves the staged upgrade off.
	ReleaseSignerCert string `yaml:"release-signer-cert" json:"release_signer_cert" mapstructure:"release-signer-cert"`
}

// ErrReleaseSignerCert is returned when the configured release signer
// certificate cannot be read or parsed.
type ErrReleaseSignerCert struct {
	Path string
	Err  error
}

func (e *ErrReleaseSignerCert) Error() string {
	return fmt.Sprintf("luks: release signer certificate %s: %v", e.Path, e.Err)
}

func (e *ErrReleaseSignerCert) Unwrap() error { return e.Err }

// errNoPEMCertificate is wrapped when the file holds no PEM CERTIFICATE block.
var errNoPEMCertificate = errors.New("no PEM CERTIFICATE block")

// LoadReleaseSigner reads the release signer certificate. A nil section or
// an empty path returns nil, nil: no staged upgrade is configured.
func (c *LUKS) LoadReleaseSigner() (*x509.Certificate, error) {
	if c == nil || c.ReleaseSignerCert == "" {
		return nil, nil
	}
	path := c.ReleaseSignerCert
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &ErrReleaseSignerCert{Path: path, Err: err}
	}
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, &ErrReleaseSignerCert{Path: path, Err: errNoPEMCertificate}
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, &ErrReleaseSignerCert{Path: path, Err: err}
		}
		return cert, nil
	}
}
