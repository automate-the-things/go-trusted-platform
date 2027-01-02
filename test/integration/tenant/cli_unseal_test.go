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
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingCLI stands in for platformctl: it records its arguments, one per
// line, and the bytes of the file --key-file names, beside itself.
const recordingCLI = `#!/bin/sh
here=$(dirname "$0")
printf '%s\n' "$@" > "$here/args"
while [ $# -gt 0 ]; do
	if [ "$1" = "--key-file" ]; then
		cp "$2" "$here/key"
		printf '%s' "$2" > "$here/keypath"
	fi
	shift
done
printf '{"tenant_name":"acme","success":true}'
`

// TestCLIAdapterUnsealTenantBarrier_KeyBytesExact hands the CLI every byte of
// the key in a file: the key is on no command line, and the file is gone
// afterwards. It needs no daemon.
func TestCLIAdapterUnsealTenantBarrier_KeyBytesExact(t *testing.T) {
	for name, key := range map[string][]byte{
		"bytes that are no text": {0x00, 0xff, 0x80, 'k', 'e', 'y', 0x00},
		"trailing line end":      []byte("passphrase\r\n"),
		"only a line end":        []byte("\n"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cliPath := filepath.Join(dir, "platformctl")
			require.NoError(t, os.WriteFile(cliPath, []byte(recordingCLI), 0o700))
			adapter := &CLIAdapter{cliPath: cliPath}
			adapter.remember("tenant-id", "acme")

			result, err := adapter.UnsealTenantBarrier(context.Background(), UnsealTenantBarrierOptions{TenantID: "tenant-id", Key: key})
			require.NoError(t, err)
			assert.True(t, result.Success)

			got, err := os.ReadFile(filepath.Join(dir, "key"))
			require.NoError(t, err, "the key comes in a file")
			assert.Equal(t, key, got)

			args, err := os.ReadFile(filepath.Join(dir, "args"))
			require.NoError(t, err)
			for _, arg := range strings.Split(string(args), "\n") {
				assert.NotEqual(t, base64.StdEncoding.EncodeToString(key), arg)
				assert.NotEqual(t, hex.EncodeToString(key), arg)
			}

			keyPath, err := os.ReadFile(filepath.Join(dir, "keypath"))
			require.NoError(t, err)
			assert.NoFileExists(t, string(keyPath), "the key file is removed after the command")
		})
	}
}
