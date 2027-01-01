// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package commands

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	daemonsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/daemon"
)

func TestVersion_ClientOnlyNeedsNoDaemon(t *testing.T) {
	orig := app.Version
	t.Cleanup(func() { app.Version = orig })

	cases := []struct {
		name    string
		version string
		format  cli.OutputFormat
		want    string
	}{
		{name: "table with a release version", version: "3.1.4", format: cli.OutputFormatTable, want: "3.1.4"},
		{name: "json falls back to dev", version: "", format: cli.OutputFormatJSON, want: `"client_version": "dev"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app.Version = tc.version
			// No context: a daemon connection would fail.
			flags := func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: tc.format, NoColor: true} }

			out, err := runCommand(t, NewVersionCommand(flags), "--client")

			require.NoError(t, err)
			assert.Contains(t, out, tc.want)
		})
	}
}

func TestPrintVersionTable_ListsComponents(t *testing.T) {
	var buf bytes.Buffer
	version := &daemonsvc.VersionInfo{Version: "2.0.0", GoVersion: "go1.25", Components: map[string]string{"xkms": "1.4.0"}}

	_, err := captureStdout(t, func() error { return printVersionTable(healthPrinter(&buf), version) })

	require.NoError(t, err)
	out := buf.String()
	for _, want := range []string{"Server Version:", "2.0.0", "go1.25", "Component Versions:", "xkms", "1.4.0"} {
		assert.Contains(t, out, want)
	}
}
