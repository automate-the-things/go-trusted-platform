// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package commands

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	daemonsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/daemon"
)

func TestPrintStatusTable_RendersPlatformSystemAndTPMInfo(t *testing.T) {
	var buf bytes.Buffer
	status := &daemonsvc.StatusInfo{
		Status: "running",
		Info: &daemonsvc.PlatformInfo{
			Hostname:   "node-1",
			PlatformID: "plat-42",
			FIPSMode:   true,
			SystemInfo: &daemonsvc.SystemInfo{OS: "linux", NumCPUs: 8, TotalMemoryMB: 4096, AvailableMemoryMB: 1024},
			TPMInfo:    &daemonsvc.TPMInfo{Manufacturer: "IFX", FirmwareVersion: "7.85"},
		},
	}

	_, err := captureStdout(t, func() error { return printStatusTable(healthPrinter(&buf), status) })

	require.NoError(t, err)
	out := buf.String()
	for _, want := range []string{"System Status: running", "node-1", "plat-42", "8", "4096 MB total, 1024 MB available", "IFX", "7.85"} {
		assert.Contains(t, out, want)
	}
}
