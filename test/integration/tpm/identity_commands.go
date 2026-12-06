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
// (GetDeviceAttributes) and tpm flush (FlushTransientContexts).
type IdentityCommands interface {
	Name() string
	Setup(ctx context.Context) error
	Teardown() error

	Status(ctx context.Context) (*IdentityStatusResult, error)
	DeviceAttributes(ctx context.Context) (*DeviceAttributesResult, error)
	Flush(ctx context.Context) (*FlushResult, error)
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
