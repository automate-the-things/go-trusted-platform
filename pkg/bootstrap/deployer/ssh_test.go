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

package deployer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestKey generates an unencrypted ed25519 private key in PKCS#8 PEM
// form and writes it to path. The key is valid enough for keys.ParsePEM,
// letting Connect tests reach the post-key-load code paths without any
// network I/O.
func generateTestKey(t *testing.T, path string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("failed to marshal pkcs8 key: %v", err)
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, keyBytes, 0o600); err != nil {
		t.Fatalf("failed to write test key: %v", err)
	}
}

// knownHostsPath returns a usable known_hosts pin path rooted in a temp
// directory. NewSSHClient only checks the path is non-empty; Connect roots a
// file-backed store in its parent directory.
func knownHostsPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "known_hosts")
}

func TestNewSSHClient_MissingHost(t *testing.T) {
	_, err := NewSSHClient("", 22, "root", "/key", knownHostsPath(t))
	var target ErrInvalidDeployConfig
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrInvalidDeployConfig, got %T: %v", err, err)
	}
	if target.Field != "host" {
		t.Errorf("expected field host, got %q", target.Field)
	}
}

func TestNewSSHClient_MissingUser(t *testing.T) {
	_, err := NewSSHClient("h", 22, "", "/key", knownHostsPath(t))
	var target ErrInvalidDeployConfig
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrInvalidDeployConfig, got %T: %v", err, err)
	}
	if target.Field != "user" {
		t.Errorf("expected field user, got %q", target.Field)
	}
}

func TestNewSSHClient_MissingKeyPath(t *testing.T) {
	_, err := NewSSHClient("h", 22, "root", "", knownHostsPath(t))
	var target ErrInvalidDeployConfig
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrInvalidDeployConfig, got %T: %v", err, err)
	}
	if target.Field != "ssh_key_path" {
		t.Errorf("expected field ssh_key_path, got %q", target.Field)
	}
}

// TestNewSSHClient_MissingKnownHostsPath locks in the fail-closed posture
// that replaced trust-on-first-use: even with valid connection details, a
// client cannot be built without a pinned host-key store, and the rejection
// happens before any network or key I/O.
func TestNewSSHClient_MissingKnownHostsPath(t *testing.T) {
	_, err := NewSSHClient("h", 22, "root", "/key", "")
	var target ErrInvalidDeployConfig
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrInvalidDeployConfig, got %T: %v", err, err)
	}
	if target.Field != "known_hosts_path" {
		t.Errorf("expected field known_hosts_path, got %q", target.Field)
	}
}

func TestNewSSHClient_ValidArgs(t *testing.T) {
	client, err := NewSSHClient("h", 0, "root", "/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if client.IsConnected() {
		t.Error("expected new client to not be connected")
	}
	// Port 0 should default to 22.
	if client.port != DefaultSSHPort {
		t.Errorf("expected port to default to %d, got %d", DefaultSSHPort, client.port)
	}
}

// TestSSHClient_Connect_MissingKey verifies key loading moved to Connect:
// a nonexistent key file surfaces ErrSSHKeyRead.
func TestSSHClient_Connect_MissingKey(t *testing.T) {
	client, err := NewSSHClient("192.0.2.1", 22, "root", "/nonexistent/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	err = client.Connect(ctx)
	var target ErrSSHKeyRead
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrSSHKeyRead, got %T: %v", err, err)
	}
}

// TestSSHClient_Connect_UnparseableKey verifies an unparseable key file
// surfaces ErrSSHKeyParse from Connect.
func TestSSHClient_Connect_UnparseableKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "bad_key")
	if err := os.WriteFile(keyPath, []byte("not a valid ssh key"), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewSSHClient("192.0.2.1", 22, "root", keyPath, knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)

	err = client.Connect(ctx)
	var target ErrSSHKeyParse
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrSSHKeyParse, got %T: %v", err, err)
	}
}

// TestSSHClient_Connect_Unreachable verifies that with a valid key and a
// pinned store, an unreachable host surfaces ErrSSHConnect (the dial fails
// at the TCP layer before host-key verification).
func TestSSHClient_Connect_Unreachable(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "test_key")
	generateTestKey(t, keyPath)

	client, err := NewSSHClient("192.0.2.1", 22, "root", keyPath, knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}

	// Short timeout so the test does not block on the unroutable address.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	t.Cleanup(cancel)

	err = client.Connect(ctx)
	if err == nil {
		client.Close()
		t.Fatal("expected error connecting to unreachable host")
	}
	var target ErrSSHConnect
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrSSHConnect, got %T: %v", err, err)
	}
}

func TestSSHClient_Run_NotConnected(t *testing.T) {
	client, err := NewSSHClient("192.0.2.1", 22, "root", "/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}

	_, err = client.Run(context.Background(), "echo hello")
	var target ErrSSHNotConnected
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrSSHNotConnected, got %T: %v", err, err)
	}
}

func TestSSHClient_CopyFileStream_NotConnected(t *testing.T) {
	client, err := NewSSHClient("192.0.2.1", 22, "root", "/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}

	err = client.CopyFileStream(context.Background(), "/tmp/local", "/tmp/remote")
	var target ErrSSHNotConnected
	if !errors.As(err, &target) {
		t.Fatalf("expected ErrSSHNotConnected, got %T: %v", err, err)
	}
}

func TestSSHClient_IsConnected_Default(t *testing.T) {
	client, err := NewSSHClient("192.0.2.1", 22, "root", "/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}
	if client.IsConnected() {
		t.Error("expected new client to not be connected")
	}
}

func TestSSHClient_Close_NotConnected(t *testing.T) {
	client, err := NewSSHClient("192.0.2.1", 22, "root", "/key", knownHostsPath(t))
	if err != nil {
		t.Fatalf("NewSSHClient failed: %v", err)
	}

	// Close on a non-connected client should not error.
	if err := client.Close(); err != nil {
		t.Errorf("expected no error closing non-connected client, got %v", err)
	}
}

// connectedClient is an SSHClient connected through the fake dial.
func connectedClient(t *testing.T, s *fakeSession) *SSHClient {
	t.Helper()
	useFakeDial(t, s, nil)
	cfg := deployFixture(t)
	client, err := NewSSHClient(cfg.Host, 0, cfg.User, cfg.SSHKeyPath, cfg.KnownHostsPath)
	require.NoError(t, err)
	require.NoError(t, client.Connect(t.Context()))
	require.True(t, client.IsConnected())
	return client
}

func TestSSHClient_RunOutput(t *testing.T) {
	cause := errFake{what: "exit 1"}
	s := &fakeSession{rules: []sessionRule{
		{match: "ok", stdout: "out"},
		{match: "stderr", stdout: "out", stderr: "err", err: cause},
		{match: "stdout", stdout: "out", err: cause},
	}}
	client := connectedClient(t, s)

	out, err := client.Run(t.Context(), "ok")
	require.NoError(t, err)
	assert.Equal(t, "out", out)

	out, err = client.Run(t.Context(), "stderr")
	assert.Equal(t, "err", out, "stderr is preferred on failure")
	var cmdErr ErrSSHCommand
	require.ErrorAs(t, err, &cmdErr)
	assert.ErrorIs(t, err, cause)

	out, err = client.Run(t.Context(), "stdout")
	assert.Equal(t, "out", out, "stdout is the fallback without stderr")
	require.ErrorAs(t, err, &cmdErr)
}

func TestSSHClient_CopyFile(t *testing.T) {
	s := &fakeSession{}
	client := connectedClient(t, s)
	payload := []byte("binary\x00'payload'\n")
	local := filepath.Join(t.TempDir(), "blob")
	require.NoError(t, os.WriteFile(local, payload, 0o600))

	require.NoError(t, client.CopyFile(t.Context(), local, "/remote/blob"))
	require.Len(t, s.runs, 1)
	encoded, ok := strings.CutPrefix(s.runs[0], "echo '")
	require.True(t, ok)
	encoded, ok = strings.CutSuffix(encoded, "' | base64 -d > /remote/blob")
	require.True(t, ok)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	assert.Equal(t, payload, decoded)

	var readErr ErrFileRead
	require.ErrorAs(t, client.CopyFile(t.Context(), filepath.Join(t.TempDir(), "missing"), "/r"), &readErr)
}

func TestSSHClient_CopyFileStream(t *testing.T) {
	s := &fakeSession{uploadFail: "/fail"}
	client := connectedClient(t, s)
	local := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(local, []byte("tar"), 0o600))

	require.NoError(t, client.CopyFileStream(t.Context(), local, "/remote/image.tar"))
	assert.Equal(t, []string{"/remote/image.tar"}, s.uploads)

	var copyErr ErrFileCopy
	require.ErrorAs(t, client.CopyFileStream(t.Context(), local, "/fail"), &copyErr)
	assert.Equal(t, "/fail", copyErr.Remote)

	var readErr ErrFileRead
	require.ErrorAs(t, client.CopyFileStream(t.Context(), filepath.Join(t.TempDir(), "missing"), "/r"), &readErr)
}

func TestSSHClient_StatRemote(t *testing.T) {
	tests := []struct {
		name      string
		rule      sessionRule
		wantSize  int64
		wantMtime int64
		target    any
	}{
		{name: "size and mtime", rule: sessionRule{stdout: "123 456\n"}, wantSize: 123, wantMtime: 456},
		{name: "missing", rule: sessionRule{stdout: "MISSING\n"}, target: &ErrRemoteFileNotFound{}},
		{name: "empty", rule: sessionRule{}, target: &ErrRemoteFileNotFound{}},
		{name: "wrong field count", rule: sessionRule{stdout: "1 2 3"}, target: &ErrUnexpectedStatOutput{}},
		{name: "bad size", rule: sessionRule{stdout: "x 2"}, target: &ErrFileRead{}},
		{name: "bad mtime", rule: sessionRule{stdout: "1 y"}, target: &ErrFileRead{}},
		{name: "run fails", rule: sessionRule{err: errFake{what: "stat"}}, target: &ErrSSHCommand{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := tt.rule
			rule.match = "stat -c"
			client := connectedClient(t, &fakeSession{rules: []sessionRule{rule}})
			size, mtime, err := client.StatRemote(t.Context(), "/data/file")
			if tt.target != nil {
				require.ErrorAs(t, err, tt.target)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantSize, size)
			assert.Equal(t, tt.wantMtime, mtime)
		})
	}

	notConnected, err := NewSSHClient("h", 22, "u", "/k", "/kh")
	require.NoError(t, err)
	_, _, err = notConnected.StatRemote(t.Context(), "/data/file")
	var nc ErrSSHNotConnected
	require.ErrorAs(t, err, &nc)
}

func TestSSHClient_CloseReturnsTheSessionErrorOnce(t *testing.T) {
	closeErr := errFake{what: "close"}
	s := &fakeSession{closeErr: closeErr}
	client := connectedClient(t, s)

	require.ErrorIs(t, client.Close(), closeErr)
	assert.True(t, s.closed)
	assert.False(t, client.IsConnected())
	require.NoError(t, client.Close(), "a second Close is a no-op")
	_, err := client.Run(t.Context(), "true")
	var nc ErrSSHNotConnected
	require.ErrorAs(t, err, &nc)
}
