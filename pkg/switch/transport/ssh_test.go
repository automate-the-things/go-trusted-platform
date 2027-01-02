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

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/knownhosts"
	"golang.org/x/crypto/ssh"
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

func TestSSHOpen_MissingKeyPath(t *testing.T) {
	sess, err := newSSHTransport().Open(context.Background(), Target{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
	})
	if sess != nil {
		t.Fatal("expected nil session when no key is named")
	}
	var invalid ErrInvalidTarget
	if !errors.As(err, &invalid) {
		t.Fatalf("expected ErrInvalidTarget, got: %T %v", err, err)
	}
	if invalid.Field != "ssh_key" {
		t.Fatalf("expected field 'ssh_key', got: %s", invalid.Field)
	}
}

func TestSSHOpen_MissingKeyFile(t *testing.T) {
	sess, err := newSSHTransport().Open(context.Background(), Target{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KeyPath:        "/nonexistent/path/to/key",
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
	})
	if sess != nil {
		t.Fatal("expected nil session for missing key file")
	}
	var keyErr ErrKeyLoad
	if !errors.As(err, &keyErr) {
		t.Fatalf("expected ErrKeyLoad, got: %T %v", err, err)
	}
	if keyErr.Path != "/nonexistent/path/to/key" {
		t.Fatalf("expected the key's path, got: %s", keyErr.Path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected the file error as the cause, got: %v", err)
	}
}

func TestSSHOpen_InvalidKeyContent(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "bad_key")
	if err := os.WriteFile(tmpFile, []byte("not-a-valid-key"), 0o600); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}
	sess, err := newSSHTransport().Open(context.Background(), Target{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KeyPath:        tmpFile,
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
	})
	if sess != nil {
		t.Fatal("expected nil session for invalid key content")
	}
	var keyErr ErrKeyLoad
	if !errors.As(err, &keyErr) {
		t.Fatalf("expected ErrKeyLoad, got: %T %v", err, err)
	}
}

// TestSSHOpen_MissingKnownHostsPath locks in the fail-closed posture that
// replaced trust-on-first-use: even with a fully valid private key, a session
// cannot be opened without a pinned host-key store, and the rejection happens
// before any network I/O.
func TestSSHOpen_MissingKnownHostsPath(t *testing.T) {
	sess, err := newSSHTransport().Open(context.Background(), Target{
		Host:    "192.0.2.1",
		Port:    22,
		User:    "admin",
		KeyPath: writeTestSSHKey(t),
		// KnownHostsPath intentionally empty.
	})
	if sess != nil {
		t.Fatal("expected nil session when no known-hosts pin is provisioned")
	}
	var invalid ErrInvalidTarget
	if !errors.As(err, &invalid) {
		t.Fatalf("expected ErrInvalidTarget, got: %T %v", err, err)
	}
	if invalid.Field != "known_hosts_path" {
		t.Fatalf("expected field 'known_hosts_path', got: %s", invalid.Field)
	}
}

func TestSSHOpen_KnownHostsStoreFailure(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatalf("write parent file: %v", err)
	}
	path := filepath.Join(parent, "known_hosts")
	sess, err := newSSHTransport().Open(context.Background(), Target{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KeyPath:        writeTestSSHKey(t),
		KnownHostsPath: path,
	})
	if sess != nil {
		t.Fatal("expected nil session when the known-hosts store cannot open")
	}
	var storeErr ErrPinStore
	if !errors.As(err, &storeErr) {
		t.Fatalf("expected ErrPinStore, got %T %v", err, err)
	}
	if storeErr.Path != path {
		t.Fatalf("path = %q, want %q", storeErr.Path, path)
	}
}

func TestSSHOpen_DialFailure(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostKey, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "known_hosts")
	pins, err := newKnownHostsStore(path)
	if err != nil {
		t.Fatalf("open pins: %v", err)
	}
	pin := knownhosts.PinFromPublicKey("127.0.0.1", hostKeyScope, "tor-1", hostKey, "manual")
	if err := pins.Add(context.Background(), pin); err != nil {
		t.Fatalf("add pin: %v", err)
	}

	// A cancelled context makes the dial fail before any packet is sent.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sess, err := newSSHTransport().Open(ctx, Target{
		Host:           "127.0.0.1",
		Port:           1,
		User:           "admin",
		KeyPath:        writeTestSSHKey(t),
		KnownHostsPath: path,
		PinOwner:       "tor-1",
	})
	if sess != nil {
		t.Fatal("expected nil session when the dial fails")
	}
	var connErr ErrConnectionFailed
	if !errors.As(err, &connErr) {
		t.Fatalf("expected ErrConnectionFailed, got %T %v", err, err)
	}
	if connErr.Host != "127.0.0.1" {
		t.Fatalf("host = %q, want 127.0.0.1", connErr.Host)
	}
	if connErr.Cause == nil {
		t.Fatal("expected the dial error as the cause")
	}
}

// fakeSession is an in-memory session.Session that records the commands it
// ran and returns canned output.
type fakeSession struct {
	ran      []string
	stdout   []byte
	stderr   []byte
	runErr   error
	afterRun func()
	closeErr error
	closed   bool
}

func (f *fakeSession) Run(_ context.Context, cmd string) ([]byte, []byte, error) {
	f.ran = append(f.ran, cmd)
	if f.afterRun != nil {
		f.afterRun()
	}
	return f.stdout, f.stderr, f.runErr
}

func (f *fakeSession) Shell(context.Context) error { return nil }

func (f *fakeSession) Upload(context.Context, io.Reader, string, fs.FileMode) error { return nil }

func (f *fakeSession) Close() error {
	f.closed = true
	return f.closeErr
}

var errFakeRemote = errors.New("fake remote failure")

func TestSSHSession_Execute(t *testing.T) {
	tests := []struct {
		name    string
		session *fakeSession
	}{
		{name: "returns stdout on success", session: &fakeSession{stdout: []byte("Vlan10 up\n")}},
		{
			name:    "returns a run failure with the command and stderr",
			session: &fakeSession{stderr: []byte("% Invalid command"), runErr: errFakeRemote},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess := &sshSession{sess: tt.session}
			results, err := sess.Execute(context.Background(), []string{"show vlan brief"})
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if !slices.Equal(tt.session.ran, []string{"show vlan brief"}) {
				t.Fatalf("session ran %q, want %q", tt.session.ran, "show vlan brief")
			}
			if len(results) != 1 {
				t.Fatalf("%d results, want 1", len(results))
			}
			got := results[0]
			if got.Command != "show vlan brief" {
				t.Fatalf("command = %q, want %q", got.Command, "show vlan brief")
			}
			if string(got.Stdout) != string(tt.session.stdout) || string(got.Stderr) != string(tt.session.stderr) {
				t.Fatalf("result = %+v, want stdout and stderr carried", got)
			}
			if !errors.Is(got.Err, tt.session.runErr) {
				t.Fatalf("result error = %v, want %v", got.Err, tt.session.runErr)
			}
		})
	}
}

// TestSSHSession_ExecuteStopsWithTheContext ends the context during the first
// command: the second is not sent and the first keeps its result.
func TestSSHSession_ExecuteStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	remote := &fakeSession{stdout: []byte("ok"), afterRun: cancel}
	results, err := (&sshSession{sess: remote}).Execute(ctx, []string{"one", "two"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Execute() error = %v, want %v", err, context.Canceled)
	}
	if !slices.Equal(remote.ran, []string{"one"}) {
		t.Fatalf("session ran %q, want only the first command", remote.ran)
	}
	if len(results) != 1 || results[0].Command != "one" || string(results[0].Stdout) != "ok" {
		t.Fatalf("results = %+v, want the first command's", results)
	}
}

func TestSSHSession_Close(t *testing.T) {
	t.Run("closes the session and returns its error", func(t *testing.T) {
		remote := &fakeSession{closeErr: errFakeRemote}
		sess := &sshSession{sess: remote}
		if err := sess.Close(); !errors.Is(err, errFakeRemote) {
			t.Fatalf("Close() = %v, want %v", err, errFakeRemote)
		}
		if !remote.closed {
			t.Fatal("expected the session to be closed")
		}
	})
	t.Run("nil session is a no-op", func(t *testing.T) {
		sess := &sshSession{}
		if err := sess.Close(); err != nil {
			t.Fatalf("Close() on nil session = %v, want nil", err)
		}
	})
}

func TestNewKnownHostsStore(t *testing.T) {
	t.Run("opens a store in the known_hosts directory", func(t *testing.T) {
		store, err := newKnownHostsStore(filepath.Join(t.TempDir(), "known_hosts"))
		if err != nil {
			t.Fatalf("newKnownHostsStore() error = %v", err)
		}
		if store == nil {
			t.Fatal("expected a non-nil store")
		}
	})
	t.Run("fails when the parent is a regular file", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
			t.Fatalf("write parent file: %v", err)
		}
		store, err := newKnownHostsStore(filepath.Join(parent, "known_hosts"))
		if err == nil {
			t.Fatal("expected an error for a parent that is not a directory")
		}
		if store != nil {
			t.Fatal("expected a nil store on error")
		}
	})
}
