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
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// secretCmd is a command whose standard input holds stdin and whose messages
// are dropped.
func secretCmd(stdin string) *cobra.Command {
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetErr(io.Discard)
	return cmd
}

// secretFile writes content to a file in the test's directory.
func secretFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// answerPrompts replaces the terminal with the given answers, one per prompt,
// and returns the buffers the prompts handed out. A prompt beyond the last
// answer fails, as standard input that is no terminal does.
func answerPrompts(t *testing.T, answers ...string) *[][]byte {
	t.Helper()
	handedOut := &[][]byte{}
	original := readTerminalSecret
	readTerminalSecret = func(int) ([]byte, error) {
		if len(*handedOut) == len(answers) {
			return nil, errNoTerminal
		}
		buf := []byte(answers[len(*handedOut)])
		*handedOut = append(*handedOut, buf)
		return buf, nil
	}
	t.Cleanup(func() { readTerminalSecret = original })
	return handedOut
}

var errNoTerminal = errors.New("inappropriate ioctl for device")

// runBarrierVerb runs `barrier <args>` through its command, as platformctl
// does, and returns what it wrote to standard error.
func runBarrierVerb(flags *cli.CommonFlags, stdin string, args ...string) (string, error) {
	cmd := NewBarrierCommand(func() *cli.CommonFlags { return flags })
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetOut(io.Discard)
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stderr.String(), err
}

// TestBarrierSecret_FileStdinAndPrompt sends the passphrase of init and of
// unseal from a file, from standard input and from the terminal. One trailing
// line end is not part of it, and nothing but the prompt is written.
func TestBarrierSecret_FileStdinAndPrompt(t *testing.T) {
	const passphrase = " correct horse\tbattery "
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{name: "no line end", content: passphrase, want: passphrase},
		{name: "LF", content: passphrase + "\n", want: passphrase},
		{name: "CRLF", content: passphrase + "\r\n", want: passphrase},
		{name: "one line end only", content: passphrase + "\n\n", want: passphrase + "\n"},
		{name: "a bare CR stays", content: passphrase + "\r", want: passphrase + "\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, flags := startUnsealRecordingServer(t)
			f := flags(cli.OutputFormatJSON)
			require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: "acme"}))
			answerPrompts(t)

			path := secretFile(t, tc.content)
			for _, verb := range []string{"init", "unseal"} {
				_, err := runBarrierVerb(f, "", verb, "acme", "--passphrase-file", path)
				require.NoError(t, err, "%s from a file", verb)
				_, err = runBarrierVerb(f, tc.content, verb, "acme", "--passphrase-file", "-")
				require.NoError(t, err, "%s from standard input", verb)
			}

			want := [][]byte{[]byte(tc.want), []byte(tc.want)}
			assert.Equal(t, want, srv.passphrases)
			assert.Equal(t, want, unsealKeys(srv))
		})
	}

	t.Run("prompt", func(t *testing.T) {
		srv, flags := startUnsealRecordingServer(t)
		f := flags(cli.OutputFormatJSON)
		require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: "acme"}))

		handedOut := answerPrompts(t, passphrase, passphrase, passphrase)
		initStderr, err := runBarrierVerb(f, "", "init", "acme")
		require.NoError(t, err)
		require.Len(t, *handedOut, 2, "init asks twice")
		assert.Contains(t, initStderr, "a lost passphrase loses the tenant's data")

		unsealStderr, err := runBarrierVerb(f, "", "unseal", "acme")
		require.NoError(t, err)
		require.Len(t, *handedOut, 3, "unseal asks once")

		assert.Equal(t, [][]byte{[]byte(passphrase)}, srv.passphrases)
		assert.Equal(t, [][]byte{[]byte(passphrase)}, unsealKeys(srv))
		assert.NotContains(t, initStderr+unsealStderr, passphrase)
		for i, buf := range *handedOut {
			assert.Equal(t, make([]byte, len(passphrase)), buf, "prompt %d: the buffer is cleared after use", i)
		}
	})

	t.Run("two answers that differ", func(t *testing.T) {
		srv, flags := startUnsealRecordingServer(t)
		handedOut := answerPrompts(t, "first-answer", "other-answer")
		stderr, err := runBarrierVerb(flags(cli.OutputFormatJSON), "", "init", "acme")
		require.ErrorAs(t, err, new(ErrInvalidArguments))
		assert.NotContains(t, stderr+err.Error(), "answer")
		assert.Empty(t, srv.passphrases)
		for i, buf := range *handedOut {
			assert.Equal(t, make([]byte, len(buf)), buf, "prompt %d: the buffer is cleared", i)
		}
	})

	t.Run("no terminal", func(t *testing.T) {
		_, flags := startUnsealRecordingServer(t)
		answerPrompts(t)
		for _, verb := range []string{"init", "unseal"} {
			_, err := runBarrierVerb(flags(cli.OutputFormatJSON), "", verb, "acme")
			require.ErrorAs(t, err, new(ErrBarrierSecretRead), verb)
			require.ErrorIs(t, err, errNoTerminal, verb)
			assert.Contains(t, err.Error(), "--passphrase-file", "%s names the way without a terminal", verb)
		}
	})
}

// unsealKeys returns the key of every unseal request the server received.
func unsealKeys(srv *unsealRecordingServer) [][]byte {
	var keys [][]byte
	for _, r := range srv.unsealRequests() {
		keys = append(keys, r.GetKey())
	}
	return keys
}

// TestBarrierSecret_KeyFileBytesExact sends every byte of a key file, its
// trailing line end included.
func TestBarrierSecret_KeyFileBytesExact(t *testing.T) {
	srv, flags := startUnsealRecordingServer(t)
	f := flags(cli.OutputFormatJSON)
	require.NoError(t, runTenantCreate(f, &createTenantOptions{Name: "acme"}))

	var want [][]byte
	for _, key := range []string{
		"\x00\xff\r\n key \x80\r\n",
		"\n",
		strings.Repeat("k", maxBarrierSecretBytes),
	} {
		_, err := runBarrierVerb(f, "", "unseal", "acme", "--key-file", secretFile(t, key))
		require.NoError(t, err)
		_, err = runBarrierVerb(f, key, "unseal", "acme", "--key-file", "-")
		require.NoError(t, err)
		want = append(want, []byte(key), []byte(key))
	}
	assert.Equal(t, want, unsealKeys(srv))

	_, err := runBarrierVerb(f, "", "unseal", "acme", "--key-file", secretFile(t, strings.Repeat("k", maxBarrierSecretBytes+1)))
	require.ErrorAs(t, err, new(ErrInvalidArguments), "a longer key is refused, never cut")
	_, err = runBarrierVerb(f, "", "unseal", "acme", "--key-file", filepath.Join(t.TempDir(), "absent"))
	require.ErrorAs(t, err, new(ErrBarrierSecretRead))
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = runBarrierVerb(f, "", "unseal", "acme", "--key-file", t.TempDir())
	require.ErrorAs(t, err, new(ErrBarrierSecretRead), "a directory is no key file")
	assert.Len(t, unsealKeys(srv), len(want), "a refused key must not reach the unseal RPC")
}

// noDaemon fails the test when a verb asks for the connection to the daemon.
func noDaemon(t *testing.T) *cli.CommonFlags {
	t.Helper()
	return &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		GetContext: func() (*cli.Context, error) {
			t.Error("the verb looked for the daemon before it refused the secret")
			return nil, errors.New("no context")
		},
	}
}

// TestBarrierSecret_EmptyRefused refuses an empty secret from every source
// before any call is made.
func TestBarrierSecret_EmptyRefused(t *testing.T) {
	empty, lineEnd := secretFile(t, ""), secretFile(t, "\r\n")
	for name, args := range map[string][]string{
		"init, empty file":              {"init", "acme", "--passphrase-file", empty},
		"init, only a line end":         {"init", "acme", "--passphrase-file", lineEnd},
		"init, empty standard input":    {"init", "acme", "--passphrase-file", "-"},
		"init, empty flag":              {"init", "acme", "--passphrase-file", ""},
		"init, empty answer":            {"init", "acme"},
		"unseal, empty passphrase file": {"unseal", "acme", "--passphrase-file", empty},
		"unseal, only a line end":       {"unseal", "acme", "--passphrase-file", lineEnd},
		"unseal, empty key file":        {"unseal", "acme", "--key-file", empty},
		"unseal, empty standard input":  {"unseal", "acme", "--key-file", "-"},
		"unseal, empty key file flag":   {"unseal", "acme", "--key-file", ""},
		"unseal, empty answer":          {"unseal", "acme"},
	} {
		t.Run(name, func(t *testing.T) {
			handedOut := answerPrompts(t, "")
			_, err := runBarrierVerb(noDaemon(t), "", args...)
			var invalid ErrInvalidArguments
			require.ErrorAs(t, err, &invalid)
			assert.Contains(t, invalid.Reason, "empty")
			if len(args) > 2 {
				assert.Empty(t, *handedOut, "a flag with an empty value is no request to prompt")
			}
		})
	}
}

// TestBarrierSecret_BothSourcesRefused refuses every pair of sources in one
// call before any call is made, and names the flags without their values.
func TestBarrierSecret_BothSourcesRefused(t *testing.T) {
	sources := [][2]string{
		{"--passphrase-file", secretFile(t, "secret-pass")},
		{"--key-file", secretFile(t, "secret-key")},
	}
	for i, first := range sources {
		for _, second := range sources[i+1:] {
			t.Run(first[0]+" "+second[0], func(t *testing.T) {
				_, err := runBarrierVerb(noDaemon(t), "", "unseal", "acme", first[0], first[1], second[0], second[1])
				var invalid ErrInvalidArguments
				require.ErrorAs(t, err, &invalid)
				assert.Equal(t, "specify only one of "+first[0]+" or "+second[0], invalid.Reason)
			})
		}
	}
}

// TestBarrierSecret_RefusedKeyNotQuoted keeps the bytes of a refused key out of
// the error text, for a file and for standard input.
func TestBarrierSecret_RefusedKeyNotQuoted(t *testing.T) {
	key := strings.Repeat("Z", maxBarrierSecretBytes+1)
	for path, stdin := range map[string]string{secretFile(t, key): "", "-": key} {
		stderr, err := runBarrierVerb(noDaemon(t), stdin, "unseal", "acme", "--key-file", path)
		require.ErrorAs(t, err, new(ErrInvalidArguments))
		assert.NotContains(t, stderr+err.Error(), "Z")
	}
}

// TestBarrierUnseal_TakesNoKeyArgument refuses a key given as an argument of
// the command: neither flag exists, nothing is sent to the daemon, and the
// value appears neither in the error nor in the output.
func TestBarrierUnseal_TakesNoKeyArgument(t *testing.T) {
	for flag, value := range map[string]string{
		"--key-hex":    hex.EncodeToString([]byte("sample")),
		"--key-base64": base64.StdEncoding.EncodeToString([]byte("sample")),
	} {
		for form, given := range map[string][]string{
			"separate value": {flag, value},
			"joined value":   {flag + "=" + value},
		} {
			t.Run(flag+" "+form, func(t *testing.T) {
				daemon := noDaemon(t)
				cmd := NewBarrierCommand(func() *cli.CommonFlags { return daemon })
				var output bytes.Buffer
				cmd.SetOut(&output)
				cmd.SetErr(&output)
				cmd.SetArgs(append([]string{"unseal", "acme"}, given...))

				err := cmd.Execute()
				require.EqualError(t, err, "unknown flag: "+flag)
				assert.NotContains(t, output.String(), value)
			})
		}
	}
}
