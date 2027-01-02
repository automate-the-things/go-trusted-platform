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

package installer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/consolelogin"
)

const (
	// installedRoot is where the installer mounts the root of the system it
	// installs.
	installedRoot = "/mnt"

	// consoleLoginAccount is the one account of an installed node.
	consoleLoginAccount = "root"

	// screenTerminals is the number of virtual terminals with a login.
	screenTerminals = 6
)

// passwordTerminal is the inittab line of a virtual terminal that asks for
// the password.
func passwordTerminal(n int) string {
	return fmt.Sprintf("tty%d::respawn:/sbin/getty 38400 tty%d", n, n)
}

// hardwareKeyTerminal is the inittab line of a virtual terminal that asks for
// the registered hardware key. getty opens the terminal and asks for no name.
func hardwareKeyTerminal(n int) string {
	return fmt.Sprintf("tty%d::respawn:/sbin/getty -n -l %s 38400 tty%d", n, consolelogin.ProgramPath, n)
}

// ConsoleLoginError reports that a hardware key was not registered for the
// login at the screen, whose terminals still ask for the password. The key
// still unlocks the disk.
type ConsoleLoginError struct {
	Err error
}

func (e *ConsoleLoginError) Error() string {
	return "the hardware key unlocks the disk but is not registered for the login at the screen: " + e.Err.Error()
}

func (e *ConsoleLoginError) Unwrap() error { return e.Err }

// registerConsoleLogin registers the key for the login at the screen of the
// system under root, and makes tty1 to tty6 ask for it. The serial line of the
// controller's console keeps its password. When it fails, every terminal
// keeps its password.
func registerConsoleLogin(root string, registration *consolelogin.Registration) error {
	program, err := os.Stat(filepath.Join(root, consolelogin.ProgramPath))
	if err != nil {
		return &WrappedError{Msg: "the login program is not on the installed system", Err: err}
	}
	if !program.Mode().IsRegular() || program.Mode().Perm()&0o100 == 0 {
		return &MessageError{Msg: "the login program of the installed system cannot be run"}
	}

	inittabPath := filepath.Join(root, "etc", "inittab")
	inittab, err := os.ReadFile(inittabPath)
	if err != nil {
		return &WrappedError{Msg: "failed to read inittab", Err: err}
	}
	lines := strings.Split(string(inittab), "\n")
	switched := 0
	for i, line := range lines {
		for n := 1; n <= screenTerminals; n++ {
			if line == passwordTerminal(n) {
				lines[i] = hardwareKeyTerminal(n)
				switched++
			}
		}
	}
	if switched != screenTerminals {
		return &MessageError{Msg: fmt.Sprintf("inittab has %d of the %d terminals of the screen", switched, screenTerminals)}
	}

	registrationPath := filepath.Join(root, consolelogin.RegistrationPath)
	if err := consolelogin.Write(registrationPath, registration); err != nil {
		return err
	}
	if err := consolelogin.ReplaceFile(inittabPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		_ = os.Remove(registrationPath)
		return err
	}
	return nil
}

// registerConsoleLogin registers the credential that fido2-cred made on
// devicePath for the login at the screen. credential is the output of
// fido2-cred -M.
func (f *FIDO2Enrollment) registerConsoleLogin(ctx context.Context, devicePath, credential string) error {
	// A login needs the key's PIN, so a key without one could never log in.
	info, err := exec.CommandContext(ctx, "fido2-token", "-I", devicePath).Output()
	if err != nil {
		return &ConsoleLoginError{Err: &WrappedError{Msg: "failed to read the options of the hardware key", Err: err}}
	}
	if !hasClientPIN(string(info)) {
		return &ConsoleLoginError{Err: &MessageError{Msg: "the hardware key has no PIN"}}
	}

	// fido2-cred checks the credential's attestation and prints its ID and
	// its public key.
	verify := exec.CommandContext(ctx, "fido2-cred", "-V", "-h")
	verify.Stdin = strings.NewReader(credential + "\n")
	output, err := verify.Output()
	if err != nil {
		return &ConsoleLoginError{Err: &WrappedError{Msg: "failed to verify the credential", Err: err}}
	}
	idLine, publicKey, _ := bytes.Cut(output, []byte("\n"))
	credentialID, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(idLine)))
	if err != nil {
		return &ConsoleLoginError{Err: &WrappedError{Msg: "invalid credential ID", Err: err}}
	}
	block, _ := pem.Decode(publicKey)
	if block == nil {
		return &ConsoleLoginError{Err: &MessageError{Msg: "the credential has no public key"}}
	}

	if err := registerConsoleLogin(f.config.InstalledRoot, &consolelogin.Registration{
		CredentialID: base64.RawURLEncoding.EncodeToString(credentialID),
		PublicKey:    string(pem.EncodeToMemory(block)),
		RelyingParty: f.config.RelyingPartyID,
		Account:      f.config.LoginAccount,
	}); err != nil {
		return &ConsoleLoginError{Err: err}
	}
	return nil
}

// hasClientPIN reports whether the output of fido2-token -I names a PIN that
// is set. An option the key supports and has not set is named noclientPin.
func hasClientPIN(info string) bool {
	for line := range strings.Lines(info) {
		options, found := strings.CutPrefix(strings.TrimSpace(line), "options:")
		if !found {
			continue
		}
		for option := range strings.SplitSeq(options, ",") {
			if strings.TrimSpace(option) == "clientPin" {
				return true
			}
		}
	}
	return false
}

// installConsoleLoginProgram copies platform-login from the first of media
// that holds it to the system under root. It reports whether one did.
func installConsoleLoginProgram(root string, media []string) (bool, error) {
	for _, medium := range media {
		program, err := os.ReadFile(filepath.Join(medium, "platformd-bin", filepath.Base(consolelogin.ProgramPath)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, &WrappedError{Msg: "failed to read the login program", Err: err}
		}
		if err := consolelogin.ReplaceFile(filepath.Join(root, consolelogin.ProgramPath), program, 0o755); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}
