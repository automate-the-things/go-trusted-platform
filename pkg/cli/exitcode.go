package cli

import (
	"errors"
	"fmt"
	"io"
)

// ExitGenericFailure is the process exit code of any command failure that
// does not carry its own code.
const ExitGenericFailure = 1

// ExitError carries the process exit code a command failure maps to, for
// verbs whose documented exit codes distinguish failures (docs/vpn/cli.md).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return "command failed"
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// ExitCode maps a command's error to the process exit code: 0 for nil, the
// code of an ExitError anywhere in the chain, and ExitGenericFailure for
// everything else.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit *ExitError
	if errors.As(err, &exit) && exit.Code != 0 {
		return exit.Code
	}
	return ExitGenericFailure
}

// RenderedError marks a failure the command has already printed as its result,
// so the entry point exits non-zero without describing it a second time. The
// command's typed error stays reachable through errors.As.
type RenderedError struct {
	Err error
}

func (e *RenderedError) Error() string {
	if e.Err == nil {
		return "command failed"
	}
	return e.Err.Error()
}

func (e *RenderedError) Unwrap() error {
	return e.Err
}

// RefusalReason returns why a server refused an operation: the message of its
// reply, or that it did not report success when the reply carries none. A
// command that returns a RenderedError prints it with the refusal.
func RefusalReason(message string) string {
	if message == "" {
		return "the server did not report success"
	}
	return message
}

// ReportError writes a command's error to w, unless the command has already
// rendered it, and returns the process exit code.
func ReportError(w io.Writer, err error) int {
	var rendered *RenderedError
	if err != nil && !errors.As(err, &rendered) {
		fmt.Fprintf(w, "Error: %v\n", err)
	}
	return ExitCode(err)
}
