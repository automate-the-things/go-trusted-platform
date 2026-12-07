//go:build integration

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

package tenant

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeUnsealCLI writes a stand-in platformctl that records its argv (one
// argument per line) and its stdin byte for byte, then answers the unseal
// JSON the adapter decodes.
func fakeUnsealCLI(t *testing.T) (cliPath, argsPath, stdinPath string) {
	t.Helper()
	dir := t.TempDir()
	argsPath = filepath.Join(dir, "args")
	stdinPath = filepath.Join(dir, "stdin")
	cliPath = filepath.Join(dir, "platformctl")
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + argsPath + "'\n" +
		"cat > '" + stdinPath + "'\n" +
		"printf '{\"tenant_name\":\"acme\",\"success\":true}\\n'\n"
	require.NoError(t, os.WriteFile(cliPath, []byte(script), 0o700))
	return cliPath, argsPath, stdinPath
}

// TestCLIAdapterUnsealTenantBarrier_KeyBytesExact checks that the CLI adapter
// hands UnsealTenantBarrierOptions.Key to platformctl unchanged: the key is
// bytes, so it goes through --key-file - (sent exactly), not
// --passphrase-file - (which trims a trailing LF and CR), and a key ending in
// either byte reaches the server as it does through the other adapters.
func TestCLIAdapterUnsealTenantBarrier_KeyBytesExact(t *testing.T) {
	for name, key := range map[string][]byte{
		"trailing LF":   []byte("legacy-key\n"),
		"trailing CRLF": []byte("legacy-key\r\n"),
		"binary":        {0x00, 0xff, 0x0d, 0x0a, 0x0d},
	} {
		t.Run(name, func(t *testing.T) {
			cliPath, argsPath, stdinPath := fakeUnsealCLI(t)
			a := &CLIAdapter{cliPath: cliPath}
			a.remember("t-1", "acme")

			res, err := a.UnsealTenantBarrier(context.Background(), UnsealTenantBarrierOptions{TenantID: "t-1", Key: key})
			require.NoError(t, err)
			assert.True(t, res.Success)

			got, err := os.ReadFile(stdinPath)
			require.NoError(t, err)
			assert.Equal(t, key, got, "platformctl must receive the key bytes exactly")

			rawArgs, err := os.ReadFile(argsPath)
			require.NoError(t, err)
			args := strings.Split(strings.TrimSuffix(string(rawArgs), "\n"), "\n")
			assert.Equal(t, []string{"tenant", "barrier", "unseal", "acme", "--key-file", "-", "--output", "json"}, args)
		})
	}
}
