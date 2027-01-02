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

// platform-login is the login program of the terminals at a node's screen when
// a hardware key was registered at the installation. getty starts it in the
// place of login(1). It asks for the PIN and a touch of the registered key,
// verifies the key's answer to a fresh challenge and starts a session of the
// registered account. It has no other way in, and it needs neither the network
// nor platformd.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/consolelogin"
)

// loginProgram starts the session. With -f it asks for no password: the
// hardware key was the check.
const loginProgram = "/bin/login"

func main() {
	// A key press does not end the program between the key's answer and its
	// record. The session gets the default handling back at its start.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP)

	terminal, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		terminal = ""
	}
	trail := &auditTrail{path: auditLogPath, kernelLog: kernelLogPath, terminal: terminal}
	l := &login{
		out:          os.Stdout,
		registration: consolelogin.RegistrationPath,
		waitForEnter: func() error { return readLine(os.Stdin) },
		// A string holds a copy of the PIN until the program ends, which it
		// does right after the login: login(1) replaces it or getty restarts.
		readPIN:      func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) },
		assert:       assertWithKey(fido2.NewDefaultEnumerator()),
		record:       trail.record,
		startSession: startSession,
	}
	if err := l.run(context.Background()); err != nil {
		os.Exit(1)
	}
}

// readLine reads to the end of the line, one byte at a time, so that nothing
// typed ahead is lost to the PIN prompt.
func readLine(r io.Reader) error {
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 && (b[0] == '\n' || b[0] == '\r') {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// assertWithKey asks a hardware key of devices for the assertion.
func assertWithKey(devices fido2.HIDDeviceEnumerator) func(context.Context, string, []byte, []byte) ([]byte, error) {
	return func(ctx context.Context, relyingParty string, options, pin []byte) ([]byte, error) {
		cfg := fido2.DefaultConfig
		cfg.RelyingPartyID = relyingParty
		cfg.RequireUserVerification = true
		handler, err := fido2.NewHandler(&cfg, devices)
		if err != nil {
			return nil, err
		}
		defer func() { _ = handler.Close() }()
		request := fido2.WebAuthnAssertionRequest{OptionsJSON: options}
		if len(pin) > 0 {
			if request.PIN, err = secure.NewSecret(pin); err != nil {
				return nil, err
			}
			defer request.PIN.Destroy()
		}
		return handler.Assert(ctx, request)
	}
}

// startSession replaces the program by login(1) for account.
func startSession(account string) error {
	return syscall.Exec(loginProgram, []string{"login", "-f", account}, os.Environ())
}
