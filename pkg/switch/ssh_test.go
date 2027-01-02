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

package switchmgmt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport/transporttest"
)

// writeTestSSHKey generates an unencrypted ed25519 private key in PKCS#8 PEM
// form, writes it to a temp file, and returns the path. The key is valid
// enough for keys.ParsePEM, letting tests reach the post-precondition code
// paths without any network I/O.
func writeTestSSHKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

func TestOpenExecutor_NilConfig(t *testing.T) {
	executor, err := openExecutor(context.Background(), nil)
	if executor != nil {
		t.Fatal("expected nil executor for nil config")
	}
	var nilCfg ErrNilConfig
	if !errors.As(err, &nilCfg) {
		t.Fatalf("expected ErrNilConfig, got: %T %v", err, err)
	}
}

func TestOpenExecutor_MissingKeyFile(t *testing.T) {
	config := &Config{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		SSHKey:         "/nonexistent/path/to/key",
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
	}
	executor, err := openExecutor(context.Background(), config)
	if executor != nil {
		t.Fatal("expected nil executor for missing key file")
	}
	var connErr ErrSSHConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrSSHConnectionFailed, got: %T %v", err, err)
	}
	if connErr.Host != "192.0.2.1" {
		t.Fatalf("expected host '192.0.2.1', got: %s", connErr.Host)
	}
}

func TestOpenExecutor_InvalidKeyContent(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "bad_key")
	if err := os.WriteFile(tmpFile, []byte("not-a-valid-key"), 0o600); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	config := &Config{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		SSHKey:         tmpFile,
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
	}
	executor, err := openExecutor(context.Background(), config)
	if executor != nil {
		t.Fatal("expected nil executor for invalid key content")
	}
	var connErr ErrSSHConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrSSHConnectionFailed, got: %T %v", err, err)
	}
}

// TestOpenExecutor_MissingKnownHostsPath locks in the fail-closed posture
// that replaced trust-on-first-use: even with a fully valid private key,
// an executor cannot be built without a pinned host-key store, and the
// rejection happens before any network I/O.
func TestOpenExecutor_MissingKnownHostsPath(t *testing.T) {
	config := &Config{
		Host:   "192.0.2.1",
		Port:   22,
		User:   "admin",
		SSHKey: writeTestSSHKey(t),
		// KnownHostsPath intentionally empty.
	}
	executor, err := openExecutor(context.Background(), config)
	if executor != nil {
		t.Fatal("expected nil executor when no known-hosts pin is provisioned")
	}
	var connErr ErrSSHConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrSSHConnectionFailed, got: %T %v", err, err)
	}
	var invalidCfg ErrInvalidConfig
	if !errors.As(err, &invalidCfg) {
		t.Fatalf("expected wrapped ErrInvalidConfig, got: %T %v", err, err)
	}
	if invalidCfg.Field != "known_hosts_path" {
		t.Fatalf("expected field 'known_hosts_path', got: %s", invalidCfg.Field)
	}
}

// fakeSession is an in-memory transport.Session that records the command it
// ran and returns canned output.
type fakeSession struct {
	ranCommand string
	stdout     []byte
	stderr     []byte
	runErr     error
	execErr    error
	noResult   bool
	closeErr   error
	closed     bool
}

func (f *fakeSession) Execute(_ context.Context, commands []string) ([]transport.Result, error) {
	f.ranCommand = strings.Join(commands, "\n")
	if f.execErr != nil || f.noResult {
		return nil, f.execErr
	}
	return []transport.Result{{Command: f.ranCommand, Stdout: f.stdout, Stderr: f.stderr, Err: f.runErr}}, nil
}

func (f *fakeSession) Close() error {
	f.closed = true
	return f.closeErr
}

var errFakeRemote = errors.New("fake remote failure")

func TestSSHExecutor_Execute(t *testing.T) {
	tests := []struct {
		name       string
		session    *fakeSession
		wantOutput string
		wantErr    bool
	}{
		{
			name:       "returns stdout on success",
			session:    &fakeSession{stdout: []byte("Vlan10 up\n")},
			wantOutput: "Vlan10 up\n",
		},
		{
			name:    "wraps a run failure with the command and stderr",
			session: &fakeSession{stderr: []byte("% Invalid command"), runErr: errFakeRemote},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &sessionExecutor{sess: tt.session}
			out, err := exec.Execute(context.Background(), "show vlan brief")
			if tt.session.ranCommand != "show vlan brief" {
				t.Fatalf("session ran %q, want %q", tt.session.ranCommand, "show vlan brief")
			}
			if out != tt.wantOutput {
				t.Fatalf("output = %q, want %q", out, tt.wantOutput)
			}
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var cmdErr ErrCommandFailed
			if !errors.As(err, &cmdErr) {
				t.Fatalf("expected ErrCommandFailed, got %T %v", err, err)
			}
			if cmdErr.Command != "show vlan brief" || cmdErr.Output != "% Invalid command" {
				t.Fatalf("ErrCommandFailed = %+v, want command and stderr carried", cmdErr)
			}
			if !errors.Is(cmdErr.Cause, errFakeRemote) {
				t.Fatalf("cause = %v, want %v", cmdErr.Cause, errFakeRemote)
			}
		})
	}
}

func TestSSHExecutor_Close(t *testing.T) {
	t.Run("closes the session and returns its error", func(t *testing.T) {
		sess := &fakeSession{closeErr: errFakeRemote}
		exec := &sessionExecutor{sess: sess}
		if err := exec.Close(); !errors.Is(err, errFakeRemote) {
			t.Fatalf("Close() = %v, want %v", err, errFakeRemote)
		}
		if !sess.closed {
			t.Fatal("expected the session to be closed")
		}
	})
	t.Run("nil session is a no-op", func(t *testing.T) {
		exec := &sessionExecutor{}
		if err := exec.Close(); err != nil {
			t.Fatalf("Close() on nil session = %v, want nil", err)
		}
	})
}

func TestHostKeyOwner(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		want   string
	}{
		{name: "prefers the switch name", config: &Config{Name: "tor-1", Host: "192.0.2.1"}, want: "tor-1"},
		{name: "falls back to the host", config: &Config{Host: "192.0.2.1"}, want: "192.0.2.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hostKeyOwner(tt.config); got != tt.want {
				t.Fatalf("hostKeyOwner() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestSessionExecutor_NoResult fails a command whose result is missing.
func TestSessionExecutor_NoResult(t *testing.T) {
	tests := []struct {
		name    string
		session *fakeSession
		cause   error
	}{
		{name: "the session gives an error", session: &fakeSession{execErr: errFakeRemote}, cause: errFakeRemote},
		{name: "the session gives nothing", session: &fakeSession{noResult: true}, cause: errNoResult},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := (&sessionExecutor{sess: tt.session}).Execute(context.Background(), "show vlan brief")
			if out != "" {
				t.Fatalf("output = %q, want none", out)
			}
			var cmdErr ErrCommandFailed
			if !errors.As(err, &cmdErr) || cmdErr.Command != "show vlan brief" {
				t.Fatalf("error = %T %v, want ErrCommandFailed of the command", err, err)
			}
			if !errors.Is(cmdErr.Cause, tt.cause) {
				t.Fatalf("cause = %v, want %v", cmdErr.Cause, tt.cause)
			}
		})
	}
}

func TestOpenExecutor_KnownHostsStoreFailure(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatalf("write parent file: %v", err)
	}
	config := &Config{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		SSHKey:         writeTestSSHKey(t),
		KnownHostsPath: filepath.Join(parent, "known_hosts"),
	}
	executor, err := openExecutor(context.Background(), config)
	if executor != nil {
		t.Fatal("expected nil executor when the known-hosts store cannot open")
	}
	var connErr ErrSSHConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrSSHConnectionFailed, got %T %v", err, err)
	}
	if connErr.Host != "192.0.2.1" {
		t.Fatalf("host = %q, want 192.0.2.1", connErr.Host)
	}
}

func TestOpenExecutor_DialFailure(t *testing.T) {
	// A cancelled context makes the dial fail before any packet is sent.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	config := wireConfig(transporttest.NewSSHSwitch(t, nil))
	executor, err := openExecutor(ctx, config)
	if executor != nil {
		t.Fatal("expected nil executor when the dial fails")
	}
	var connErr ErrSSHConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrSSHConnectionFailed, got %T %v", err, err)
	}
	if connErr.Cause == nil {
		t.Fatal("expected the dial error as the cause")
	}
}
