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

package tpm

import (
	"context"
	"encoding/json"
	"os"
)

var _ IdentityCommands = (*CLIAdapter)(nil)

// runJSON runs one platformctl command with `-o json` and decodes its output.
func (c *CLIAdapter) runJSON(ctx context.Context, method string, out any, args ...string) error {
	args = append(args, "-o", "json")
	output, err := c.runCommand(ctx, args...)
	if err != nil {
		return ErrCallFailed{Protocol: "CLI", Method: method, Err: err}
	}
	if err := json.Unmarshal(output, out); err != nil {
		return ErrCallFailed{Protocol: "CLI", Method: method, Err: err}
	}
	return nil
}

// Status runs `tpm status`, whose IAK and IDevID rows call HasIAK and
// HasIDevID.
func (c *CLIAdapter) Status(ctx context.Context) (*IdentityStatusResult, error) {
	var result IdentityStatusResult
	if err := c.runJSON(ctx, "tpm status", &result, "tpm", "status"); err != nil {
		return nil, err
	}
	return &result, nil
}

// DeviceAttributes runs `tpm device attributes` (GetDeviceAttributes).
func (c *CLIAdapter) DeviceAttributes(ctx context.Context) (*DeviceAttributesResult, error) {
	var result DeviceAttributesResult
	if err := c.runJSON(ctx, "tpm device attributes", &result, "tpm", "device", "attributes"); err != nil {
		return nil, err
	}
	return &result, nil
}

// Flush runs `tpm flush` (FlushTransientContexts).
func (c *CLIAdapter) Flush(ctx context.Context) (*FlushResult, error) {
	var result FlushResult
	if err := c.runJSON(ctx, "tpm flush", &result, "tpm", "flush"); err != nil {
		return nil, err
	}
	return &result, nil
}

// IAKInfo runs `tpm iak info` (GetIAKInfo).
func (c *CLIAdapter) IAKInfo(ctx context.Context) (*IdentityKeyInfoResult, error) {
	var result IdentityKeyInfoResult
	if err := c.runJSON(ctx, "tpm iak info", &result, "tpm", "iak", "info"); err != nil {
		return nil, err
	}
	return &result, nil
}

// IAKCSR runs `tpm iak csr --common-name <cn>` (CreateIAKCSR).
func (c *CLIAdapter) IAKCSR(ctx context.Context, commonName string) (*CSRResult, error) {
	var result CSRResult
	if err := c.runJSON(ctx, "tpm iak csr", &result, "tpm", "iak", "csr", "--common-name", commonName); err != nil {
		return nil, err
	}
	return &result, nil
}

// IAKCert runs `tpm iak certificate` (GetIAKCertificate).
func (c *CLIAdapter) IAKCert(ctx context.Context) (*IdentityCertResult, error) {
	var result IdentityCertResult
	if err := c.runJSON(ctx, "tpm iak certificate", &result, "tpm", "iak", "certificate"); err != nil {
		return nil, err
	}
	return &result, nil
}

// IAKDelete runs `tpm iak delete` (DeleteIAK). The daemon refuses, so the
// returned error carries the CLI's refusal text.
func (c *CLIAdapter) IAKDelete(ctx context.Context) (*IdentityDeleteResult, error) {
	var result IdentityDeleteResult
	if err := c.runJSON(ctx, "tpm iak delete", &result, "tpm", "iak", "delete"); err != nil {
		return nil, err
	}
	return &result, nil
}

// LDevIDCreate runs `tpm idevid ldevid create` (CreateLDevID), writing the
// issued certificate to out and the CSR to out+".csr".
func (c *CLIAdapter) LDevIDCreate(ctx context.Context, commonName, out string) (*LDevIDCreateResult, error) {
	var result LDevIDCreateResult
	if err := c.runJSON(ctx, "tpm idevid ldevid create", &result,
		"tpm", "idevid", "ldevid", "create", "--common-name", commonName, "--out", out); err != nil {
		return nil, err
	}
	return &result, nil
}

// IAKInstall writes certPEM to a temporary file and runs `tpm iak install
// --cert-file <file>` (InstallIAKCertificate).
func (c *CLIAdapter) IAKInstall(ctx context.Context, certPEM string) (*IdentityInstallResult, error) {
	return c.installCert(ctx, "iak", certPEM)
}

// IDevIDCert runs `tpm idevid certificate` (GetIDevIDCertificate).
func (c *CLIAdapter) IDevIDCert(ctx context.Context) (*IdentityCertResult, error) {
	var result IdentityCertResult
	if err := c.runJSON(ctx, "tpm idevid certificate", &result, "tpm", "idevid", "certificate"); err != nil {
		return nil, err
	}
	return &result, nil
}

// IDevIDInstall writes certPEM to a temporary file and runs `tpm idevid
// install --cert-file <file>` (InstallIDevIDCertificate).
func (c *CLIAdapter) IDevIDInstall(ctx context.Context, certPEM string) (*IdentityInstallResult, error) {
	return c.installCert(ctx, "idevid", certPEM)
}

// installCert runs `tpm <key> install --cert-file` on a temporary copy of
// certPEM.
func (c *CLIAdapter) installCert(ctx context.Context, key, certPEM string) (*IdentityInstallResult, error) {
	method := "tpm " + key + " install"
	f, err := os.CreateTemp("", "identity-cli-"+key+"-*.pem")
	if err != nil {
		return nil, ErrCallFailed{Protocol: "CLI", Method: method, Err: err}
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(certPEM); err != nil {
		_ = f.Close()
		return nil, ErrCallFailed{Protocol: "CLI", Method: method, Err: err}
	}
	if err := f.Close(); err != nil {
		return nil, ErrCallFailed{Protocol: "CLI", Method: method, Err: err}
	}
	var result IdentityInstallResult
	if err := c.runJSON(ctx, method, &result, "tpm", key, "install", "--cert-file", f.Name()); err != nil {
		return nil, err
	}
	return &result, nil
}
