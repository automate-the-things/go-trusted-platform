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

package firstboot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// The tests of this file check how the executor finds, opens and closes its TPM.

func TestDetectTPMDevice(t *testing.T) {
	logger := testLogger()
	t.Setenv("TPM2TOOLS_TCTI", "")
	useHostRoot(t)

	if _, err := detectTPMDevice(logger); !errors.Is(err, ErrNoTPMDevice) {
		t.Fatalf("no device: err = %v, want ErrNoTPMDevice", err)
	}
	writeHostFile(t, "/dev/tpm0", nil)
	if got, err := detectTPMDevice(logger); err != nil || got != "/dev/tpm0" {
		t.Fatalf("tpm0 = %q, %v", got, err)
	}
	writeHostFile(t, "/dev/tpmrm0", nil)
	if got, err := detectTPMDevice(logger); err != nil || got != "/dev/tpmrm0" {
		t.Fatalf("tpmrm0 = %q, %v", got, err)
	}

	for tcti, want := range map[string]string{
		"device:/dev/tpm1":       "/dev/tpm1",
		"swtpm:path=/run/s.sock": "swtpm:path=/run/s.sock",
		"/dev/tpm2":              "/dev/tpm2",
	} {
		t.Setenv("TPM2TOOLS_TCTI", tcti)
		if got, err := detectTPMDevice(logger); err != nil || got != want {
			t.Errorf("TCTI %q = %q, %v; want %q", tcti, got, err, want)
		}
	}
}

func TestNewExecutor_OpensTPM(t *testing.T) {
	useHostRoot(t)
	t.Setenv("TPM2TOOLS_TCTI", "device:/dev/tpmrm0")
	swap(t, &platformConfigPaths, nil)
	writeHostFile(t, "/boot/efi/tpm2/pcr-banks", []byte("platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n"))

	tpm := &fakeTPM{cfg: fullTPMConfig()}
	var opened *xkmssdk.TPMParams
	swap(t, &openTPM2, func(p *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
		opened = p
		return tpm, xkmssdk.ErrTPMNotInitialized
	})

	e, err := NewExecutor(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	if e.TPM() != tpm || e.Backend() == nil {
		t.Errorf("executor TPM = %v, backend = %v", e.TPM(), e.Backend())
	}
	if opened.Config.Device != "/dev/tpmrm0" || opened.Config.UseSimulator {
		t.Errorf("TPM opened with %+v", opened.Config)
	}
}

func TestNewExecutor_Errors(t *testing.T) {
	t.Run("no device", func(t *testing.T) {
		useHostRoot(t)
		t.Setenv("TPM2TOOLS_TCTI", "")
		if _, err := NewExecutor(context.Background(), DefaultConfig(), testLogger()); !errors.Is(err, ErrNoTPMDevice) {
			t.Fatalf("err = %v, want ErrNoTPMDevice", err)
		}
	})
	t.Run("no config", func(t *testing.T) {
		useHostRoot(t)
		t.Setenv("TPM2TOOLS_TCTI", "/dev/tpm0")
		swap(t, &platformConfigPaths, nil)
		if _, err := NewExecutor(context.Background(), DefaultConfig(), testLogger()); !errors.Is(err, ErrNoTPMConfig) {
			t.Fatalf("err = %v, want ErrNoTPMConfig", err)
		}
	})
	t.Run("open fails every attempt", func(t *testing.T) {
		useHostRoot(t)
		t.Setenv("TPM2TOOLS_TCTI", "/dev/tpm0")
		writeHostFile(t, "/boot/efi/tpm2/pcr-banks", []byte("platform-pcr=23\nplatform-pcr-bank=sha256\nkeystore-srk-handle=0x81000002\nssrk-handle=0x81000001\n"))
		swap(t, &tpmRetryDelay, 0)
		attempts := 0
		swap(t, &openTPM2, func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			attempts++
			return nil, errSeam
		})
		_, err := NewExecutor(context.Background(), DefaultConfig(), testLogger())
		if !errors.Is(err, errSeam) || attempts != 5 {
			t.Fatalf("err = %v after %d attempts, want errSeam after 5", err, attempts)
		}
	})
}

func TestInitializeTPM_SucceedsAfterRetry(t *testing.T) {
	useHostRoot(t)
	swap(t, &tpmRetryDelay, 0)
	tpm := &fakeTPM{}
	attempts := 0
	swap(t, &openTPM2, func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
		attempts++
		if attempts < 3 {
			return nil, errSeam
		}
		return tpm, nil
	})

	got, backend, err := initializeTPM(context.Background(), fullTPMConfig(), testLogger())
	if err != nil || got != tpm || backend == nil || attempts != 3 {
		t.Fatalf("initializeTPM = %v, %v, %v after %d attempts", got, backend, err, attempts)
	}
}

// A cancelled first boot does not sit out the pause between two attempts.
func TestInitializeTPM_CancelEndsTheRetryPause(t *testing.T) {
	useHostRoot(t)
	synctest.Test(t, func(t *testing.T) {
		swap(t, &tpmRetryDelay, time.Hour)
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0
		swap(t, &openTPM2, func(*xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			attempts++
			cancel()
			return nil, errSeam
		})

		started := time.Now()
		_, _, err := initializeTPM(ctx, fullTPMConfig(), testLogger())

		if waited := time.Since(started); waited != 0 || attempts != 1 {
			t.Errorf("returned after %s and %d attempts, want at once after 1", waited, attempts)
		}
		if !errors.Is(err, context.Canceled) || !errors.Is(err, errSeam) {
			t.Errorf("err = %v, want the cancellation and the last open error", err)
		}
	})
}

// TestExecutor_TPM_NilSafe verifies TPM accessor with nil TPM.
func TestExecutor_TPM_NilSafe(t *testing.T) {
	executor := &Executor{
		tpm:    nil,
		logger: testLogger(),
		config: DefaultConfig(),
	}
	if executor.TPM() != nil {
		t.Error("expected nil TPM")
	}
}

// TestExecutor_Config verifies Config accessor.
func TestExecutor_Config(t *testing.T) {
	cfg := DefaultConfig()
	executor := &Executor{
		tpm:    nil,
		logger: testLogger(),
		config: cfg,
	}
	if executor.Config() != cfg {
		t.Error("expected config to match")
	}
}

// TestExecutor_Close_NilTPM verifies Close with nil TPM.
func TestExecutor_Close_NilTPM(t *testing.T) {
	executor := &Executor{
		tpm:    nil,
		logger: testLogger(),
		config: DefaultConfig(),
	}
	err := executor.Close()
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}

// TestTPMDetector_CommandExists verifies command existence check.
func TestTPMDetector_CommandExists(t *testing.T) {
	detector := NewTPMDetector(testLogger())
	// Verify the function does not panic, even for non-existent command
	_ = detector.commandExists("ls")
	result := detector.commandExists("nonexistent_cmd_xyz_123")
	if result {
		t.Error("expected false for nonexistent command")
	}
}

// TestTPMDetector_IsSocket_NonexistentPath verifies false for missing path.
func TestTPMDetector_IsSocket_NonexistentPath(t *testing.T) {
	detector := NewTPMDetector(testLogger())
	if detector.isSocket("/nonexistent/path/socket") {
		t.Error("expected false for nonexistent path")
	}
}

// TestTPMDetector_IsDevice_NonexistentPath verifies false for missing path.
func TestTPMDetector_IsDevice_NonexistentPath(t *testing.T) {
	detector := NewTPMDetector(testLogger())
	if detector.isDevice("/nonexistent/path/device") {
		t.Error("expected false for nonexistent path")
	}
}

// TestTPMDetector_IsSocket_RegularFile verifies false for regular file.
func TestTPMDetector_IsSocket_RegularFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "regular")
	if err := os.WriteFile(path, []byte("data"), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	detector := NewTPMDetector(testLogger())
	if detector.isSocket(path) {
		t.Error("expected false for regular file")
	}
}

// TestTPMDetector_IsDevice_RegularFile verifies false for regular file.
func TestTPMDetector_IsDevice_RegularFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "regular")
	if err := os.WriteFile(path, []byte("data"), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	detector := NewTPMDetector(testLogger())
	if detector.isDevice(path) {
		t.Error("expected false for regular file")
	}
}
