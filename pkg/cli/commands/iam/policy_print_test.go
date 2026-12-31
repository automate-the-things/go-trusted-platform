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

func TestPrintPolicyDetails_Full(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	now := time.Now()
	policy := &iamsvc.Policy{
		Name:        "test-policy",
		TenantID:    "tenant-1",
		Description: "Test policy description",
		Priority:    10,
		Labels:      map[string]string{"env": "prod"},
		CreatedAt:   now,
		UpdatedAt:   &now,
	}

	printPolicyDetails(printer, policy)
	out := output.String()
	assert.Contains(t, out, "test-policy")
	assert.Contains(t, out, "tenant-1")
	assert.Contains(t, out, "Test policy description")
	assert.Contains(t, out, "10")
	assert.Contains(t, out, "env=prod")
}

func TestPrintPolicyDetails_Minimal(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	policy := &iamsvc.Policy{
		Name:      "minimal-policy",
		TenantID:  "tenant-1",
		Priority:  1,
		CreatedAt: time.Now(),
	}

	printPolicyDetails(printer, policy)
	out := output.String()
	assert.Contains(t, out, "minimal-policy")
	assert.NotContains(t, out, "Description")
}
