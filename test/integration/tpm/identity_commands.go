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

import "context"

// IdentityCommands is the IDevIDService surface row #2055 drives through
// platformctl: tpm status (HasIAK, HasIDevID), tpm device attributes
// (GetDeviceAttributes), tpm flush (FlushTransientContexts), and the IAK
// verbs that change nothing on the daemon: tpm iak info (GetIAKInfo), csr
// (CreateIAKCSR), certificate (GetIAKCertificate) and delete (DeleteIAK, which
// the daemon refuses), and the certificate installs (InstallIAKCertificate,
// InstallIDevIDCertificate) with tpm idevid certificate (GetIDevIDCertificate)
// to read back what the daemon holds.
type IdentityCommands interface {
	Name() string
	Setup(ctx context.Context) error
	Teardown() error

	Status(ctx context.Context) (*IdentityStatusResult, error)
	DeviceAttributes(ctx context.Context) (*DeviceAttributesResult, error)
	Flush(ctx context.Context) (*FlushResult, error)

	IAKInfo(ctx context.Context) (*IdentityKeyInfoResult, error)
	IAKCSR(ctx context.Context, commonName string) (*CSRResult, error)
	IAKCert(ctx context.Context) (*IdentityCertResult, error)
	IAKDelete(ctx context.Context) (*IdentityDeleteResult, error)
	IAKInstall(ctx context.Context, certPEM string) (*IdentityInstallResult, error)

	IDevIDCert(ctx context.Context) (*IdentityCertResult, error)
	IDevIDInstall(ctx context.Context, certPEM string) (*IdentityInstallResult, error)
	LDevIDCreate(ctx context.Context, commonName, out string) (*LDevIDCreateResult, error)
}

// LDevIDCreateResult is the JSON `tpm idevid ldevid create` prints.
type LDevIDCreateResult struct {
	Status         string `json:"status"`
	Success        bool   `json:"success"`
	CSRPEM         string `json:"csr_pem"`
	CertificatePEM string `json:"certificate_pem"`
}

// IdentityInstallResult is the parsed `tpm iak install -o json` and
// `tpm idevid install -o json`.
type IdentityInstallResult struct {
	Installed bool   `json:"installed"`
	Message   string `json:"message"`
}

// IdentityKeyInfoResult is the parsed `tpm iak info -o json`.
type IdentityKeyInfoResult struct {
	PublicKeyPEM   string `json:"public_key_pem"`
	Algorithm      string `json:"algorithm"`
	Handle         string `json:"handle"`
	Exists         bool   `json:"exists"`
	HasCertificate bool   `json:"has_certificate"`
}

// CSRResult is the parsed `tpm iak csr -o json`; the CLI prints the PEM
// bytes, which JSON carries as base64.
type CSRResult struct {
	CSRPEM []byte `json:"csr_pem"`
}

// IdentityCertResult is the parsed `tpm iak certificate -o json`.
type IdentityCertResult struct {
	CertificatePEM string `json:"certificate_pem"`
}

// IdentityDeleteResult is the parsed `tpm iak delete -o json`, printed only
// when the daemon reports the key deleted.
type IdentityDeleteResult struct {
	Deleted bool   `json:"deleted"`
	Message string `json:"message"`
}

// IdentityObjectStatus is one row of `tpm status -o json`.
type IdentityObjectStatus struct {
	Name          string `json:"name"`
	Role          string `json:"role"`
	HandlePresent bool   `json:"handle_present"`
	CertPresent   bool   `json:"cert_present"`
	Handle        string `json:"handle,omitempty"`
	Error         string `json:"error,omitempty"`
	Note          string `json:"note,omitempty"`
}

// IdentityStatusResult is the parsed `tpm status -o json` report.
type IdentityStatusResult struct {
	Objects []IdentityObjectStatus `json:"objects"`
}

// Object returns the row with the given name.
func (r *IdentityStatusResult) Object(name string) (IdentityObjectStatus, bool) {
	for _, obj := range r.Objects {
		if obj.Name == name {
			return obj, true
		}
	}
	return IdentityObjectStatus{}, false
}

// DeviceAttributesResult is the parsed `tpm device attributes -o json`.
type DeviceAttributesResult struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Version      string `json:"version"`
}

// FlushResult is the parsed `tpm flush -o json`.
type FlushResult struct {
	FlushedCount int64  `json:"flushed_count"`
	Message      string `json:"message"`
}
