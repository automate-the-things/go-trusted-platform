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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/consolelogin"
	"github.com/jeremyhahn/go-trusted-platform/pkg/quirks"
)

const testSerialPort = "ttyS4"

// newInstalledRoot is an installed system as the installer leaves it before
// the hardware key is enrolled: the terminals are configured and, with
// program, the login program is there.
func newInstalledRoot(t *testing.T, program bool) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"etc", "usr/bin"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	ai := &alpineInstaller{logger: createTestLogger(), config: &OSConfig{OS: OSAlpine}, quirk: quirks.Quirk{SOLPort: testSerialPort}}
	require.NoError(t, ai.configureConsole(root))

	medium := t.TempDir()
	if program {
		require.NoError(t, os.MkdirAll(filepath.Join(medium, "platformd-bin"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(medium, "platformd-bin", "platform-login"), []byte("program"), 0o644))
	}
	installed, err := installConsoleLoginProgram(root, []string{filepath.Join(medium, "absent"), medium})
	require.NoError(t, err)
	require.Equal(t, program, installed)
	return root
}

// newRegistration is the registration of a key made for the test.
func newRegistration(t *testing.T) *consolelogin.Registration {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	return &consolelogin.Registration{
		CredentialID: base64.RawURLEncoding.EncodeToString([]byte("credential")),
		PublicKey:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})),
		RelyingParty: "luks-alpine",
		Account:      "root",
	}
}

// terminals returns the respawned lines of root's inittab by terminal.
func terminals(t *testing.T, root string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "etc", "inittab"))
	require.NoError(t, err)
	lines := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if name, command, found := strings.Cut(strings.TrimSpace(line), "::respawn:"); found {
			lines[name] = command
		}
	}
	return lines
}

// passwordTerminals are the terminals of a node without a registered key.
func passwordTerminals() map[string]string {
	return map[string]string{
		"tty1":         "/sbin/getty 38400 tty1",
		"tty2":         "/sbin/getty 38400 tty2",
		"tty3":         "/sbin/getty 38400 tty3",
		"tty4":         "/sbin/getty 38400 tty4",
		"tty5":         "/sbin/getty 38400 tty5",
		"tty6":         "/sbin/getty 38400 tty6",
		testSerialPort: "/sbin/getty 115200 ttyS4 vt100",
	}
}

func TestConsoleLogin_RegisteredKeyIsAsked(t *testing.T) {
	t.Parallel()
	root := newInstalledRoot(t, true)
	registration := newRegistration(t)
	require.NoError(t, registerConsoleLogin(root, registration))

	got := terminals(t, root)
	for _, tty := range []string{"tty1", "tty2", "tty3", "tty4", "tty5", "tty6"} {
		assert.Equal(t, "/sbin/getty -n -l /usr/bin/platform-login 38400 "+tty, got[tty])
	}

	path := filepath.Join(root, "etc", "platform-login.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	read, err := consolelogin.Read(path)
	require.NoError(t, err)
	assert.Equal(t, registration, read)

	program, err := os.Stat(filepath.Join(root, "usr", "bin", "platform-login"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), program.Mode().Perm())
}

func TestConsoleLogin_ControllerConsoleKeepsThePassword(t *testing.T) {
	t.Parallel()
	root := newInstalledRoot(t, true)
	require.NoError(t, registerConsoleLogin(root, newRegistration(t)))
	got := terminals(t, root)
	assert.Equal(t, passwordTerminals()[testSerialPort], got[testSerialPort])
	assert.Len(t, got, screenTerminals+1)
}

func TestConsoleLogin_WithoutARegisteredKeyEveryTerminalKeepsThePassword(t *testing.T) {
	t.Parallel()
	t.Run("no key was enrolled", func(t *testing.T) {
		t.Parallel()
		root := newInstalledRoot(t, true)
		assert.Equal(t, passwordTerminals(), terminals(t, root))
		assert.NoFileExists(t, filepath.Join(root, consolelogin.RegistrationPath))
	})
	t.Run("the login program is not installed", func(t *testing.T) {
		t.Parallel()
		root := newInstalledRoot(t, false)
		require.Error(t, registerConsoleLogin(root, newRegistration(t)))
		assert.Equal(t, passwordTerminals(), terminals(t, root))
		assert.NoFileExists(t, filepath.Join(root, consolelogin.RegistrationPath))
	})
	t.Run("the registration is not complete", func(t *testing.T) {
		t.Parallel()
		root := newInstalledRoot(t, true)
		registration := newRegistration(t)
		registration.PublicKey = ""
		var invalid *consolelogin.RegistrationError
		require.ErrorAs(t, registerConsoleLogin(root, registration), &invalid)
		assert.Equal(t, passwordTerminals(), terminals(t, root))
	})
	t.Run("the terminals are not the installer's", func(t *testing.T) {
		t.Parallel()
		root := newInstalledRoot(t, true)
		require.NoError(t, os.WriteFile(filepath.Join(root, "etc", "inittab"), []byte(passwordTerminal(1)+"\n"), 0o644))
		require.Error(t, registerConsoleLogin(root, newRegistration(t)))
		assert.NoFileExists(t, filepath.Join(root, consolelogin.RegistrationPath))
	})
}

// installTool puts a command that prints output first on the PATH.
func installTool(t *testing.T, dir, name, output string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".out"), []byte(output), 0o600))
	script := "#!/bin/sh\ncat >\"$0.in\" </dev/stdin\necho \"$@\" >\"$0.args\"\ncat \"$0.out\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700))
}

// TestFIDO2Enrollment_RegistersTheConsoleLogin takes the public key from what
// fido2-cred prints for the credential the enrollment made.
func TestFIDO2Enrollment_RegistersTheConsoleLogin(t *testing.T) {
	want := newRegistration(t)
	credential := strings.Join([]string{"hash", want.RelyingParty, "packed", "data", "id", "signature"}, "\n")
	verified := base64.StdEncoding.EncodeToString([]byte("credential")) + "\n" + want.PublicKey

	setup := func(t *testing.T, options, verified string) (*FIDO2Enrollment, string) {
		t.Helper()
		tools := t.TempDir()
		installTool(t, tools, "fido2-token", "aaguid: 0\noptions: "+options+"\n")
		installTool(t, tools, "fido2-cred", verified)
		t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
		enrollment, err := NewFIDO2Enrollment(&FIDO2EnrollmentConfig{InstalledRoot: newInstalledRoot(t, true)})
		require.NoError(t, err)
		return enrollment, tools
	}

	t.Run("a key with a PIN", func(t *testing.T) {
		enrollment, tools := setup(t, "rk, up, noplat, clientPin", verified)
		require.NoError(t, enrollment.registerConsoleLogin(t.Context(), "/dev/hidraw0", credential))
		got, err := consolelogin.Read(filepath.Join(enrollment.config.InstalledRoot, consolelogin.RegistrationPath))
		require.NoError(t, err)
		assert.Equal(t, want, got)

		given, err := os.ReadFile(filepath.Join(tools, "fido2-cred.in"))
		require.NoError(t, err)
		assert.Equal(t, credential+"\n", string(given))
		args, err := os.ReadFile(filepath.Join(tools, "fido2-cred.args"))
		require.NoError(t, err)
		assert.Equal(t, "-V -h\n", string(args))
	})

	for name, tc := range map[string]struct{ options, verified, reason string }{
		"a key without a PIN":          {"rk, up, noplat, noclientPin", verified, "no PIN"},
		"a credential without its key": {"clientPin", base64.StdEncoding.EncodeToString([]byte("cred")) + "\n", "no public key"},
	} {
		t.Run(name, func(t *testing.T) {
			enrollment, _ := setup(t, tc.options, tc.verified)
			err := enrollment.registerConsoleLogin(t.Context(), "/dev/hidraw0", credential)
			var loginErr *ConsoleLoginError
			require.ErrorAs(t, err, &loginErr)
			assert.Contains(t, err.Error(), tc.reason)
			assert.Equal(t, passwordTerminals(), terminals(t, enrollment.config.InstalledRoot))
		})
	}
}
