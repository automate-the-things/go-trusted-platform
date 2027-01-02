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

package bmc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
)

// escapeChar is the disconnect key for the interactive console (Ctrl+] = 0x1D).
const escapeChar = 0x1D

// errCtrlX is the sentinel returned by ctlXReader when the user presses the
// disconnect key. The interactive loop translates it into a clean shutdown.
var errCtrlX = errors.New("bmc: console disconnect requested")

// consoleOptions is what the console command does with an open console.
type consoleOptions struct {
	logFile     string
	sendBreak   bool
	sendStrings []string
	sendDelay   time.Duration
}

// consoleSession is an open serial console that counts its output.
// *bmc.SOLSession is the standalone one.
type consoleSession interface {
	bmc.Console
	BytesReceived() uint64
}

// newConsoleCommand creates the console subcommand. With --bmc-host it talks
// to the BMC itself over IPMI 2.0 RMCP+. With --profile-id it opens the
// console through platformd, over the transports that carry a bidirectional
// stream.
func newConsoleCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var standalone standaloneBMCFlags
	var profileID string
	var opts consoleOptions

	cmd := &cobra.Command{
		Use:   "console",
		Short: "Open an interactive Serial Over LAN (SOL) console",
		Long: `Open an interactive SOL console session to a BMC via IPMI 2.0 RMCP+.

The console provides bidirectional character streaming with the BMC's serial
console. Press Ctrl+] to disconnect. A machine has one console session at a
time.

With --profile-id the session goes through platformd, which holds the BMC
credential and records who opened the console. The caller needs the
bmc:console scope. The gRPC, Unix socket and embedded transports carry the
console; rest, quic and mcp do not.

With --bmc-host (standalone mode) the command talks directly to the BMC over
UDP 623 and does not require platformd to be running. Redfish does not expose
a SOL transport, so this mode requires --bmc-protocol ipmi or auto.

Examples:
  # Interactive console through platformd
  platformctl bmc console --profile-id 42

  # Capture the output to a log file through platformd (no TTY required)
  platformctl bmc console --profile-id 42 --log-file /var/log/sol-r640-01.log

  # Interactive console in standalone mode
  platformctl bmc console \
    --bmc-host 192.0.2.103 \
    --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass \
    --bmc-protocol ipmi

  # Send a single serial-break and exit
  platformctl bmc console \
    --bmc-host 192.0.2.103 \
    --bmc-user admin \
    --bmc-pass-file /etc/platform/bmc.pass \
    --bmc-protocol ipmi \
    --send-break`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !standalone.isSet() {
				return runDaemonConsole(cmd.Context(), getFlags, profileID, standalone.solInstance, opts)
			}
			if err := checkModeConflict(&standalone, &bmcFlags{profileID: profileID}); err != nil {
				return err
			}
			return runConsole(cmd.Context(), &standalone, opts.logFile, opts.sendBreak, opts.sendStrings, opts.sendDelay)
		},
	}

	addStandaloneFlags(cmd, &standalone)
	cmd.Flags().StringVar(&profileID, "profile-id", "", "BMC profile ID (required for daemon mode)")
	cmd.Flags().StringVar(&opts.logFile, "log-file", "",
		"Capture SOL output to a file instead of an interactive terminal")
	cmd.Flags().BoolVar(&opts.sendBreak, "send-break", false,
		"Send a serial-break to the console and exit (no interactive session)")
	cmd.Flags().StringArrayVar(&opts.sendStrings, "send", nil,
		"Send a literal string to the console then continue. Repeatable. "+
			"Use \\r for CR, \\n for LF, \\t for TAB, \\e for ESC, \\xNN for arbitrary byte. "+
			"Pairs naturally with --log-file to drive non-interactive recoveries "+
			"(EFI Shell, GRUB cmdline edit, kernel debugger, etc.) without a TTY.")
	cmd.Flags().DurationVar(&opts.sendDelay, "send-delay", 500*time.Millisecond,
		"Delay between consecutive --send strings (default 500ms). Some BMCs and "+
			"firmware command interpreters drop bytes that arrive faster than they "+
			"can echo, so a small delay between commands is the safe default.")
	cmd.Flags().Uint8Var(&standalone.solInstance, "sol-instance", 0,
		"IPMI 2.0 SOL payload instance to activate against (Table 24-2), in "+
			"standalone mode. Zero (default) consults the platform quirk registry "+
			"and falls back to 0x01. Set "+
			"explicitly to diagnose new hardware before adding a quirk.")

	return cmd
}

// runConsole opens a SOL session against the configured BMC and uses it as
// the flags say.
func runConsole(
	ctx context.Context,
	standalone *standaloneBMCFlags,
	logFile string,
	sendBreakOnly bool,
	sendStrings []string,
	sendDelay time.Duration,
) error {
	if !standalone.isSet() {
		return ErrBMCNoMode{}
	}

	// Force IPMI when the user did not pick a protocol: SOL is IPMI-only.
	if standalone.protocol == "" || standalone.protocol == "auto" {
		standalone.protocol = string(bmc.ProtocolIPMI)
	}
	if standalone.protocol != string(bmc.ProtocolIPMI) {
		return ErrBMCConsoleNotSupported{Protocol: standalone.protocol}
	}

	client, err := resolveBMCClient(ctx, standalone, standaloneLogger())
	if err != nil {
		return err
	}
	defer client.Close()

	sol, err := client.Console(ctx)
	if err != nil {
		return ErrBMCConsoleActivate{Cause: err}
	}
	defer sol.Close()

	opts := consoleOptions{logFile: logFile, sendBreak: sendBreakOnly, sendStrings: sendStrings, sendDelay: sendDelay}
	if err := useConsole(ctx, sol, standalone.host, opts); err != nil {
		return err
	}
	if sendBreakOnly {
		reportBreakSent()
	}
	return nil
}

// useConsole does what opts says with the open console of the named machine:
// it sends a break, or it types the strings and then captures the output or
// connects the terminal. The caller closes the console.
func useConsole(ctx context.Context, console consoleSession, machine string, opts consoleOptions) error {
	if opts.sendBreak {
		if err := console.SendBreak(); err != nil {
			return ErrBMCConsoleActivate{Cause: err}
		}
		return nil
	}

	// --send strings are written to the SOL console BEFORE switching to
	// log/interactive mode. This lets operators drive recoveries from
	// pre-OS firmware (EFI Shell, GRUB, kernel debugger) without a TTY.
	if len(opts.sendStrings) > 0 {
		if err := sendStringsToSOL(ctx, console, opts.sendStrings, opts.sendDelay); err != nil {
			return err
		}
	}

	interactive := isTerminal() && opts.logFile == ""
	if !interactive {
		return runConsoleLogMode(ctx, console, opts.logFile)
	}
	return runConsoleInteractive(ctx, console, machine)
}

func reportBreakSent() { fmt.Fprintln(os.Stderr, "bmc: serial break sent") }

// daemonConsole is a console that platformd serves.
type daemonConsole struct {
	*bmcsvc.Console
	received atomic.Uint64
}

// Read reads the output of the machine and counts it.
func (c *daemonConsole) Read(p []byte) (int, error) {
	n, err := c.Console.Read(p)
	c.received.Add(uint64(n))
	return n, err
}

// BytesReceived returns how many bytes of output Read has returned.
func (c *daemonConsole) BytesReceived() uint64 { return c.received.Load() }

// end closes the session and returns the error it ended with, also when a
// Read that nobody waits for has taken that error.
func (c *daemonConsole) end() error {
	if err := c.Close(); err != nil {
		return err
	}
	// The session is over, so Read does not wait.
	if _, err := c.Console.Read(make([]byte, 1)); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// runDaemonConsole opens the console of a profile through platformd and uses
// it as opts says.
func runDaemonConsole(
	ctx context.Context,
	getFlags func() *cli.CommonFlags,
	profile string,
	solInstance uint8,
	opts consoleOptions,
) error {
	if profile == "" {
		return ErrProfileIDRequired{}
	}
	if solInstance != 0 {
		// platformd chooses the payload instance from its quirk registry.
		return ErrBMCFlagConflict{Fields: []string{"--sol-instance", "--profile-id"}}
	}
	profileID, err := strconv.ParseUint(profile, 10, 64)
	if err != nil {
		return ErrProfileIDParseFailed{Value: profile, Cause: err}
	}
	flags := getFlags()
	if err := checkConsoleTransport(flags); err != nil {
		return err
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()
	grpcClient := base.Client().BMC()
	if grpcClient == nil {
		return ErrBMCClientNotInitialized{}
	}
	attached, err := bmcsvc.NewClientFromGRPC(grpcClient).AttachConsole(ctx, profileID)
	if err != nil {
		return ErrBMCConsoleActivate{Cause: err}
	}
	console := &daemonConsole{Console: attached}

	useErr := useConsole(ctx, console, "profile "+profile, opts)
	if err := consoleEnd(useErr, console.end()); err != nil {
		return err
	}
	// platformd reports a break that the BMC did not take when the session ends.
	if opts.sendBreak {
		reportBreakSent()
	}
	return nil
}

// checkConsoleTransport refuses a transport that carries no bidirectional
// stream, before anything connects.
func checkConsoleTransport(flags *cli.CommonFlags) error {
	if flags == nil || flags.GetContext == nil {
		return cli.ErrNoContextSet{}
	}
	target, err := flags.GetContext()
	if err != nil {
		return err
	}
	switch transport := target.ResolveProtocol(); transport {
	case "unix", "grpc", "embedded":
		return nil
	default:
		return ErrBMCConsoleTransport{Transport: transport}
	}
}

// consoleEnd returns why a console session failed: useErr from its use, or
// else endErr from its end. A write to a session that had already ended does
// not say why it ended, so endErr goes before that one.
func consoleEnd(useErr, endErr error) error {
	if useErr == nil || (endErr != nil && errors.Is(useErr, io.ErrClosedPipe)) {
		return endErr
	}
	return useErr
}

// sendStringsToSOL writes each --send argument to the SOL console with the
// configured delay between writes. Escape sequences are decoded so the user
// can pass shell-quoted control bytes (\r, \n, \t, \e, \xNN) without
// shell-escaping nightmares.
func sendStringsToSOL(ctx context.Context, sol io.Writer, strs []string, delay time.Duration) error {
	for i, s := range strs {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		decoded, err := decodeSendEscapes(s)
		if err != nil {
			return ErrBMCConsoleSendDecode{Input: s, Cause: err}
		}
		if _, err := sol.Write(decoded); err != nil {
			return ErrBMCConsoleSendWrite{Index: i, Cause: err}
		}
		fmt.Fprintf(os.Stderr, "bmc: console: sent %d bytes (--send #%d)\n", len(decoded), i+1)
	}
	return nil
}

// decodeSendEscapes interprets the limited escape grammar accepted by --send.
// Recognises \r, \n, \t, \\, \e (ESC, 0x1b), and \xNN (hex byte). Anything
// else after a backslash is an error so typos don't silently turn into
// literal sequences.
func decodeSendEscapes(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(s) {
			return nil, ErrBMCConsoleSendDecodeReason{Reason: "trailing backslash"}
		}
		switch s[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		case 'e':
			out = append(out, 0x1b)
		case 'x':
			if i+2 >= len(s) {
				return nil, ErrBMCConsoleSendDecodeReason{Reason: "truncated \\xNN escape"}
			}
			var b byte
			for j := 1; j <= 2; j++ {
				b <<= 4
				h := s[i+j]
				switch {
				case h >= '0' && h <= '9':
					b |= h - '0'
				case h >= 'a' && h <= 'f':
					b |= 10 + (h - 'a')
				case h >= 'A' && h <= 'F':
					b |= 10 + (h - 'A')
				default:
					return nil, ErrBMCConsoleSendDecodeReason{Reason: "non-hex digit in \\xNN escape"}
				}
			}
			out = append(out, b)
			i += 2
		default:
			return nil, ErrBMCConsoleSendDecodeReason{Reason: "unrecognised escape \\" + string(s[i])}
		}
	}
	return out, nil
}

// runConsoleInteractive bridges stdin/stdout to the SOL session in raw-TTY
// mode. It returns when the user presses the disconnect key, the BMC closes
// the session, or the context is cancelled.
func runConsoleInteractive(ctx context.Context, console bmc.Console, machine string) error {
	stdin, stdout := os.Stdin, os.Stdout

	// The signals are taken before the terminal changes, so that none of them
	// ends the process with the terminal in raw mode.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	stdinFd := int(stdin.Fd())
	oldState, termErr := term.MakeRaw(stdinFd)
	if termErr != nil {
		return ErrBMCTTYRaw{Cause: termErr}
	}
	defer term.Restore(stdinFd, oldState)

	fmt.Fprintf(os.Stderr, "Connected to SOL console on %s. Press Ctrl+] to disconnect.\r\n", machine)

	// errCh fans in errors from both copy goroutines and the signal handler.
	errCh := make(chan error, 3)

	// BMC -> stdout
	go func() {
		_, copyErr := io.Copy(stdout, console)
		errCh <- copyErr
	}()

	// stdin -> BMC, intercepting Ctrl+]
	go func() {
		_, copyErr := io.Copy(console, &ctlXReader{r: stdin})
		errCh <- copyErr
	}()

	// Signal -> errCh
	go func() {
		select {
		case <-sigCh:
			errCh <- errCtrlX
		case <-ctx.Done():
			errCh <- ctx.Err()
		}
	}()

	err := <-errCh
	fmt.Fprint(os.Stderr, "\r\nDisconnected from SOL console.\r\n")
	if errors.Is(err, errCtrlX) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// solLogSource is what log mode reads: the console byte stream plus the
// counter behind the zero-bytes warning.
type solLogSource interface {
	io.Reader
	BytesReceived() uint64
}

// warnNoOutput says that the console sent nothing and what the usual cause is.
// Only a standalone session knows its payload instance and can take another.
func warnNoOutput(sol solLogSource) {
	direct, ok := sol.(interface{ PayloadInstance() byte })
	if !ok {
		fmt.Fprintln(os.Stderr,
			"WARNING: the console session received zero data bytes. This usually "+
				"means that BIOS console redirection is off, or that the BMC routes "+
				"serial-console output to a payload instance that platformd does not "+
				"use. Standalone mode (--bmc-host) with --sol-instance 2 checks that.")
		return
	}
	fmt.Fprintf(os.Stderr,
		"WARNING: SOL session activated on payload instance 0x%02X but "+
			"received zero data bytes. This usually means the BMC routes "+
			"serial-console output to a different instance, or that BIOS "+
			"console redirection is off. Try --sol-instance 2.\n",
		direct.PayloadInstance())
}

// runConsoleLogMode is the non-interactive capture path. It writes received
// SOL bytes to logFile (or stdout when empty) until the BMC closes the
// session, the user sends SIGINT, or the context is cancelled.
//
// The SOL reader is wrapped in a flushing writer so every packet is synced
// to disk immediately — silent SOL sessions (BIOS redirection off, wrong
// COM port) must produce a zero-byte file we can rely on rather than a
// file that could still hold buffered bytes at termination.
func runConsoleLogMode(ctx context.Context, sol solLogSource, logFile string) error {
	var dst io.Writer = os.Stdout
	var sync func() error
	if logFile != "" {
		// O_TRUNC so repeated captures don't confuse the operator with
		// old bytes from a prior run.
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return ErrBMCConsoleActivate{Cause: err}
		}
		defer f.Close()
		dst = f
		sync = f.Sync
		fmt.Fprintf(os.Stderr, "Capturing SOL session to %s. Press Ctrl+C to stop.\n", logFile)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	errCh := make(chan error, 2)

	go func() { errCh <- copySOLLog(sol, dst, sync) }()

	go func() {
		select {
		case <-sigCh:
			errCh <- errCtrlX
		case <-ctx.Done():
			errCh <- ctx.Err()
		}
	}()

	err := <-errCh

	// A successful Activate Payload followed by zero data bytes for the
	// lifetime of the session is the canonical signature of a wrong SOL
	// payload instance — the BMC routes serial bytes to a different
	// instance and our receiver sees nothing. Surface this loudly so
	// operators don't conclude "SOL is broken" and waste hours debugging
	// before they consider channel selection.
	if sol.BytesReceived() == 0 {
		warnNoOutput(sol)
	}

	if errors.Is(err, errCtrlX) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// copySOLLog copies src to dst until a read, a write or a flush fails, and
// returns that error. sync, when set, flushes dst to disk after every SOL
// packet so termination never loses in-flight bytes. A target that has nothing
// to flush, such as a pipe or a terminal, reports EINVAL or ENOTSUP; the bytes
// are written, so the capture goes on.
func copySOLLog(src io.Reader, dst io.Writer, sync func() error) error {
	buf := make([]byte, 32*1024)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				return err
			}
			if sync != nil {
				if err := sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
					return err
				}
			}
		}
		if readErr != nil {
			return readErr
		}
	}
}

// ctlXReader wraps an io.Reader and returns errCtrlX as soon as it sees the
// disconnect key in the input stream. Any bytes that arrive before the
// disconnect key are passed through to the caller.
type ctlXReader struct {
	r io.Reader
}

// Read forwards bytes from the underlying reader, terminating with errCtrlX
// the moment the disconnect key appears.
func (c *ctlXReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	for i := 0; i < n; i++ {
		if p[i] == escapeChar {
			return i, errCtrlX
		}
	}
	return n, err
}
