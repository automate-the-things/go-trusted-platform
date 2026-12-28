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
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

const (
	// maxTokenBytes bounds what is read of a token file or standard input.
	maxTokenBytes = 1 << 20

	// minRedactedPart is the length from which one dot-separated part of a
	// token is taken out of an error on its own. A shorter part can be an
	// ordinary word of the message.
	minRedactedPart = 16

	redactedToken = "[token]"
)

// verifiedToken is the printed content of a valid token.
type verifiedToken struct {
	Subject   string     `json:"subject" yaml:"subject"`
	TenantID  string     `json:"tenant_id" yaml:"tenant_id"`
	Scopes    []string   `json:"scopes" yaml:"scopes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
}

// NewTokenCommand creates the token command group
func NewTokenCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Inspect access tokens",
		Long: `Inspect access tokens. The sign-in issues and revokes them.

Supported operations:
  - verify: Verify a token and print what it holds`,
	}

	cmd.AddCommand(newTokenVerifyCommand(getFlags))

	return cmd
}

// newTokenVerifyCommand creates the token verify subcommand
func newTokenVerifyCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var tokenFile string

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify a token and print what it holds",
		Long: `Verify an access token and print its subject, tenant, scopes and expiry.

The token is read from a file, or from standard input with "-". It is no
command-line argument, because other users of the machine can read those, and
no output or error shows it.

Exit status: 0 when the token is valid. A token that is not valid ends the
command with an error that holds the reason, for example "expired" or
"bad_signature", and nothing of the token's content is printed.

Example:
  platformctl iam token verify --token-file ./TOKEN
  platformctl iam token verify --token-file - < ./TOKEN`,
		Args: noTokenArgument,
		RunE: func(cmd *cobra.Command, args []string) error {
			if tokenFile == "" {
				return ErrMissingTokenFile{}
			}
			token, err := readToken(cmd.InOrStdin(), tokenFile)
			if err != nil {
				return err
			}
			return runTokenVerify(getFlags(), token)
		},
	}

	cmd.Flags().StringVar(&tokenFile, "token-file", "", `file that holds the token, or "-" for standard input (required)`)

	return cmd
}

// noTokenArgument refuses a positional argument without repeating it, because
// it can be a token.
func noTokenArgument(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return ErrMissingTokenFile{}
	}
	return nil
}

// readToken reads the token from path, or from stdin when path is "-", and
// takes off the white space around it.
func readToken(stdin io.Reader, path string) (string, error) {
	src := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", tokenReadError(err)
		}
		defer f.Close()
		src = f
	}

	data, err := io.ReadAll(io.LimitReader(src, maxTokenBytes+1))
	if err != nil {
		return "", tokenReadError(err)
	}
	if len(data) > maxTokenBytes {
		return "", ErrTokenTooLarge{MaxBytes: maxTokenBytes}
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", ErrEmptyToken{}
	}
	return token, nil
}

// tokenReadError returns the typed read error without the path that
// fs.PathError puts in its message.
func tokenReadError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return &ErrTokenFileRead{Err: err}
}

func runTokenVerify(flags *cli.CommonFlags, token string) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	sdkClient := iamsvc.NewClientFromGRPC(base.Client().IAM())
	resp, err := sdkClient.VerifyToken(base.Context(), token)
	if err != nil {
		return &WrappedError{Msg: "the token was not verified", Err: errorWithoutToken(err, token)}
	}
	if !resp.GetValid() {
		return ErrTokenInvalid{Reason: withoutToken(resp.GetReason(), token)}
	}

	verified := verifiedToken{
		Subject:  resp.GetUserId(),
		TenantID: resp.GetTenantId(),
		Scopes:   resp.GetScopes(),
	}
	if verified.Scopes == nil {
		verified.Scopes = []string{}
	}
	if exp := resp.GetExpiresAt(); exp != 0 {
		t := time.Unix(exp, 0).UTC()
		verified.ExpiresAt = &t
	}
	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(verified)

	case cli.OutputFormatTable:
		printer.PrintSuccess("Token is valid")
		printer.PrintKeyValue("Subject", orNone(verified.Subject))
		printer.PrintKeyValue("Tenant", orNone(verified.TenantID))
		printer.PrintKeyValue("Scopes", formatStringSlice(verified.Scopes))
		printer.PrintKeyValue("Expires At", formatTimestampPtr(verified.ExpiresAt))
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// errorWithoutToken returns err, or, when its text repeats the token, an error
// with the same text and the token taken out. The cause is dropped then,
// because it still holds the token.
func errorWithoutToken(err error, token string) error {
	text := err.Error()
	clean := withoutToken(text, token)
	if clean == text {
		return err
	}
	return &MessageError{Msg: clean}
}

// withoutToken takes the token, and each long part of it, out of text.
func withoutToken(text, token string) string {
	text = strings.ReplaceAll(text, token, redactedToken)
	for _, part := range strings.Split(token, ".") {
		if len(part) >= minRedactedPart {
			text = strings.ReplaceAll(text, part, redactedToken)
		}
	}
	return text
}
