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

package tpmdetect

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// hostWith is a host rooted at root on which only the given paths are a
// socket or a device.
func hostWith(root, socket string, devices ...string) Host {
	return Host{
		Path:     func(path string) string { return filepath.Join(root, path) },
		IsSocket: func(path string) bool { return socket != "" && path == filepath.Join(root, socket) },
		IsDevice: func(path string) bool {
			for _, device := range devices {
				if path == device {
					return true
				}
			}
			return false
		},
	}
}

// writeFile writes an empty file and the directories above it.
func writeFile(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("data"), 0o600))
}

func TestTPMTypeString(t *testing.T) {
	assert.Equal(t, "hardware", HardwareTPM.String())
	assert.Equal(t, "software", SoftwareTPM.String())
	assert.Equal(t, "unknown", TPMType(99).String())
}

func TestNewKeepsTheLogger(t *testing.T) {
	logger := logging.DefaultLogger()
	assert.Same(t, logger, New(logger, Host{}).logger)
	assert.NotNil(t, New(nil, Host{}))
}

func TestIsSocket(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "test.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	regular := filepath.Join(dir, "regular")
	writeFile(t, regular)

	detector := New(logging.DefaultLogger(), Host{})
	for path, want := range map[string]bool{
		socket:                   true,
		regular:                  false,
		"/nonexistent/path/sock": false,
	} {
		assert.Equal(t, want, IsSocket(path), path)
		assert.Equal(t, want, detector.host.IsSocket(path), "the real host is the default: %s", path)
	}
}

func TestIsDevice(t *testing.T) {
	regular := filepath.Join(t.TempDir(), "regular")
	writeFile(t, regular)

	detector := New(logging.DefaultLogger(), Host{})
	for path, want := range map[string]bool{
		"/dev/null":             true,
		regular:                 false,
		"/nonexistent/path/dev": false,
	} {
		assert.Equal(t, want, IsDevice(path), path)
		assert.Equal(t, want, detector.host.IsDevice(path), "the real host is the default: %s", path)
	}
}

func TestCommandExists(t *testing.T) {
	assert.False(t, New(logging.DefaultLogger(), Host{}).commandExists("nonexistent-command-xyz-12345"))
	if _, err := os.Stat("/usr/bin/ls"); err == nil {
		assert.True(t, New(logging.DefaultLogger(), Host{}).commandExists("ls"))
	}
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/sbin"} {
		root := t.TempDir()
		detector := New(logging.DefaultLogger(), hostWith(root, ""))
		assert.False(t, detector.commandExists("swtpm"), dir)
		writeFile(t, filepath.Join(root, dir, "swtpm"))
		assert.True(t, detector.commandExists("swtpm"), dir)
	}
}

func TestDetectTPMTypeOrder(t *testing.T) {
	const socket = "/var/lib/swtpm/swtpm.sock"
	root := t.TempDir()
	tests := []struct {
		name       string
		host       Host
		wantType   TPMType
		wantDevice string
	}{
		{"a running swtpm goes before the devices", hostWith(root, socket, "/dev/tpmrm0", "/dev/tpm0"), SoftwareTPM, filepath.Join(root, socket)},
		{"the resource manager goes before the raw device", hostWith(root, "", "/dev/tpm0", "/dev/tpmrm0"), HardwareTPM, "/dev/tpmrm0"},
		{"the raw device", hostWith(root, "", "/dev/tpm0"), HardwareTPM, "/dev/tpm0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector := New(logging.DefaultLogger(), tt.host)
			tpmType, device, err := detector.DetectTPMType()
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, tpmType)
			assert.Equal(t, tt.wantDevice, device)

			tpmType, device, start, err := detector.DetectOrStartTPM(t.TempDir())
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, tpmType)
			assert.Equal(t, tt.wantDevice, device)
			assert.False(t, start, "a TPM that is there is not started")
		})
	}
	t.Run("no TPM", func(t *testing.T) {
		_, device, err := New(logging.DefaultLogger(), hostWith(root, "")).DetectTPMType()
		require.ErrorAs(t, err, new(*common.MessageError))
		assert.Empty(t, device)
	})
}

func TestDetectOrStartTPMPreparesTheStateDirectory(t *testing.T) {
	t.Run("swtpm is not installed", func(t *testing.T) {
		_, _, start, err := New(logging.DefaultLogger(), hostWith(t.TempDir(), "")).DetectOrStartTPM("")
		require.ErrorAs(t, err, new(*common.MessageError))
		assert.False(t, start)
	})
	t.Run("the state directory cannot be made", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		writeFile(t, blocker)
		_, _, start, err := New(logging.DefaultLogger(), hostWith(t.TempDir(), "")).DetectOrStartTPM(filepath.Join(blocker, "state"))
		require.ErrorAs(t, err, new(*common.WrappedError))
		assert.False(t, start)
	})
	t.Run("stale sockets and locks go away and the state stays", func(t *testing.T) {
		root := t.TempDir()
		state := filepath.Join(root, "var", "lib", "swtpm")
		writeFile(t, filepath.Join(root, "usr", "bin", "swtpm"))
		stale := []string{"swtpm.sock", "swtpm.sock.ctrl", ".lock", "tpm2-00.permall.lock"}
		for _, name := range append([]string{"tpm2-00.permall"}, stale...) {
			writeFile(t, filepath.Join(state, name))
		}

		tpmType, device, start, err := New(logging.DefaultLogger(), hostWith(root, "")).DetectOrStartTPM("")
		require.NoError(t, err)
		assert.Equal(t, SoftwareTPM, tpmType)
		assert.Equal(t, filepath.Join(state, "swtpm.sock"), device)
		assert.True(t, start, "the caller has to start swtpm")
		for _, name := range stale {
			assert.NoFileExists(t, filepath.Join(state, name))
		}
		assert.FileExists(t, filepath.Join(state, "tpm2-00.permall"))
	})
}
