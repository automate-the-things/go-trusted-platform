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

package initrd

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestTPMTypeString(t *testing.T) {
	tests := []struct {
		name     string
		tpmType  TPMType
		expected string
	}{
		{"hardware", HardwareTPM, "hardware"},
		{"software", SoftwareTPM, "software"},
		{"unknown", TPMType(99), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.tpmType.String()
			if result != tt.expected {
				t.Errorf("TPMType(%d).String() = %s, want %s", tt.tpmType, result, tt.expected)
			}
		})
	}
}

func TestNewTPMDetector(t *testing.T) {
	logger := logging.DefaultLogger()
	detector := NewTPMDetector(logger)

	if detector == nil {
		t.Fatal("NewTPMDetector returned nil")
	}
}

func TestDetectTPMTypeNoDevices(t *testing.T) {
	logger := logging.DefaultLogger()
	detector := NewTPMDetector(logger)

	// On a typical test system without TPM devices, this should fail
	// We test the error path - no TPM device found
	tpmType, device, err := detector.DetectTPMType()
	if err == nil {
		// TPM exists on this system, verify the return values are reasonable
		if device == "" {
			t.Error("expected non-empty device path when TPM is detected")
		}
		_ = tpmType
	} else if device != "" {
		// Expected error when no TPM device is available
		t.Errorf("expected empty device when no TPM found, got %s", device)
	}
}

func TestDetectOrStartTPMNoDevice(t *testing.T) {
	logger := logging.DefaultLogger()
	detector := NewTPMDetector(logger)

	tmpDir := t.TempDir()

	tpmType, device, started, err := detector.DetectOrStartTPM(tmpDir)

	// On test systems without TPM or swtpm, this may fail or succeed
	// depending on what's available
	if err != nil {
		// Expected on most CI/test systems
		if started {
			t.Error("expected started=false when error occurs")
		}
		return
	}

	// If we got here, either a TPM exists or swtpm was "prepared"
	if device == "" {
		t.Error("expected non-empty device path")
	}
	_ = tpmType
	_ = started
}

func TestDetectOrStartTPMEmptyStateDir(t *testing.T) {
	logger := logging.DefaultLogger()
	detector := NewTPMDetector(logger)

	// Pass empty string for state dir to use default
	_, _, _, err := detector.DetectOrStartTPM("")
	// Either succeeds (TPM exists) or fails (no TPM + no swtpm)
	// We just ensure it doesn't panic
	_ = err
}
