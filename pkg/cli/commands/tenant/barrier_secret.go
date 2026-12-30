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
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	flagPassphraseFile = "passphrase-file"
	flagKeyFile        = "key-file"
	flagKeyHex         = "key-hex"
	flagKeyBase64      = "key-base64"

	// stdinPath names standard input as the file of a secret.
	stdinPath = "-"

	// maxBarrierSecretBytes bounds a secret read from a file or from standard
	// input. A longer one is refused, never cut.
	maxBarrierSecretBytes = 64 << 10
)

// readTerminalSecret reads a line from the terminal without echo. Tests
// replace it, because a test process has no terminal.
var readTerminalSecret = term.ReadPassword

// ErrBarrierSecretRead is returned when the secret of a tenant barrier cannot
// be read from the source the operator named.
type ErrBarrierSecretRead struct {
	Source string
	Err    error
}

func (e ErrBarrierSecretRead) Error() string {
	return fmt.Sprintf("failed to read the barrier secret from %s: %v", e.Source, e.Err)
}

func (e ErrBarrierSecretRead) Unwrap() error {
	return e.Err
}

// barrierSecretFlags names where the secret of a tenant barrier comes from. At
// most one source is set; with none, the operator is asked at the terminal.
type barrierSecretFlags struct {
	passphraseFile string
	keyFile        string
	keyHex         string
	keyBase64      string

	// confirm asks for the passphrase twice at the terminal.
	confirm bool
}

// read returns the secret from the one source that is named. It makes no call
// to the daemon. The caller clears the returned slice after use.
func (f *barrierSecretFlags) read(cmd *cobra.Command) ([]byte, error) {
	var named []string
	for _, source := range []struct{ flag, value string }{
		{flagPassphraseFile, f.passphraseFile},
		{flagKeyFile, f.keyFile},
		{flagKeyHex, f.keyHex},
		{flagKeyBase64, f.keyBase64},
	} {
		if source.value != "" {
			named = append(named, "--"+source.flag)
		}
	}
	if len(named) > 1 {
		return nil, ErrInvalidArguments{Reason: "specify only one of " + strings.Join(named, " or ")}
	}

	var secret []byte
	var err error
	switch {
	case f.passphraseFile != "":
		secret, err = readSecretFile(cmd.InOrStdin(), f.passphraseFile)
		secret = trimLineEnd(secret)
	case f.keyFile != "":
		secret, err = readSecretFile(cmd.InOrStdin(), f.keyFile)
	case f.keyHex != "":
		// The decoder's error quotes the byte it refuses, which is part of
		// the key, so it is not reported.
		if secret, err = hex.DecodeString(strings.TrimPrefix(f.keyHex, "0x")); err != nil {
			clear(secret)
			return nil, ErrInvalidArguments{Reason: "invalid --key-hex: not an even number of hexadecimal digits"}
		}
	case f.keyBase64 != "":
		if secret, err = base64.StdEncoding.DecodeString(f.keyBase64); err != nil {
			clear(secret)
			return nil, ErrInvalidArguments{Reason: fmt.Sprintf("invalid --key-base64: %v", err)}
		}
	case secretFlagGiven(cmd):
		// A flag with an empty value, as an unset shell variable leaves it:
		// refused below, not taken as a request to prompt.
	default:
		secret, err = promptSecret(cmd.ErrOrStderr(), f.confirm)
	}
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, ErrInvalidArguments{Reason: "the barrier secret is empty"}
	}
	return secret, nil
}

// secretFlagGiven reports whether the command line carries a flag that names a
// source, whatever its value.
func secretFlagGiven(cmd *cobra.Command) bool {
	for _, name := range []string{flagPassphraseFile, flagKeyFile, flagKeyHex, flagKeyBase64} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

// readSecretFile returns every byte of the file at path, or of stdin for "-".
// It reads into one buffer, so clearing the returned slice leaves no copy.
func readSecretFile(stdin io.Reader, path string) ([]byte, error) {
	src, source := stdin, "standard input"
	if path != stdinPath {
		file, err := os.Open(path)
		if err != nil {
			return nil, ErrBarrierSecretRead{Source: "the file", Err: err}
		}
		defer file.Close()
		src, source = file, "the file"
	}

	buf := make([]byte, maxBarrierSecretBytes+1)
	n, err := io.ReadFull(src, buf)
	switch {
	case err == nil:
		clear(buf)
		return nil, ErrInvalidArguments{Reason: fmt.Sprintf("the barrier secret is longer than %d bytes", maxBarrierSecretBytes)}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:n], nil
	default:
		clear(buf)
		return nil, ErrBarrierSecretRead{Source: source, Err: err}
	}
}

// trimLineEnd removes one trailing line end, "\n" or "\r\n".
func trimLineEnd(secret []byte) []byte {
	if trimmed, ok := bytes.CutSuffix(secret, []byte("\n")); ok {
		return bytes.TrimSuffix(trimmed, []byte("\r"))
	}
	return secret
}

// promptSecret asks for the passphrase at the terminal without echo, twice
// when confirm is set. The prompt goes to out, never to the printed answer.
func promptSecret(out io.Writer, confirm bool) ([]byte, error) {
	secret, err := promptOnce(out, "Barrier passphrase: ")
	if err != nil || !confirm || len(secret) == 0 {
		return secret, err
	}
	again, err := promptOnce(out, "Repeat the barrier passphrase: ")
	defer clear(again)
	if err != nil {
		clear(secret)
		return nil, err
	}
	if !bytes.Equal(secret, again) {
		clear(secret)
		return nil, ErrInvalidArguments{Reason: "the two passphrases differ"}
	}
	return secret, nil
}

func promptOnce(out io.Writer, prompt string) ([]byte, error) {
	fmt.Fprint(out, prompt)
	secret, err := readTerminalSecret(int(os.Stdin.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		clear(secret)
		return nil, ErrBarrierSecretRead{Source: "the terminal (name a file, or - for standard input, with --" + flagPassphraseFile + ")", Err: err}
	}
	return secret, nil
}
