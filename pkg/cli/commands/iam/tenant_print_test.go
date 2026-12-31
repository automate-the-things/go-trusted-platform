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

package iam

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

func TestPrintTenantDetails_Full(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	now := time.Now()
	tenant := &iamsvc.Tenant{
		ID:   "tenant-1",
		Name: "Test Tenant",
		Settings: &iamsvc.TenantSettings{
			MaxUsers:    100,
			MfaRequired: true,
		},
		CreatedAt: now,
		UpdatedAt: &now,
	}

	printTenantDetails(printer, tenant)
	out := output.String()
	assert.Contains(t, out, "tenant-1")
	assert.Contains(t, out, "Test Tenant")
	assert.Contains(t, out, "100")
	assert.Contains(t, out, "Yes")
}

func TestPrintTenantDetails_Minimal(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	tenant := &iamsvc.Tenant{
		ID:        "tenant-2",
		Name:      "Minimal",
		CreatedAt: time.Now(),
	}

	printTenantDetails(printer, tenant)
	out := output.String()
	assert.Contains(t, out, "tenant-2")
	assert.Contains(t, out, "Minimal")
}

func TestPrintTenantDetails_UnlimitedUsers(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	tenant := &iamsvc.Tenant{
		ID:   "tenant-3",
		Name: "Unlimited",
		Settings: &iamsvc.TenantSettings{
			MaxUsers:    0,
			MfaRequired: false,
		},
		CreatedAt: time.Now(),
	}

	printTenantDetails(printer, tenant)
	out := output.String()
	assert.Contains(t, out, "unlimited")
	assert.Contains(t, out, "No")
}
