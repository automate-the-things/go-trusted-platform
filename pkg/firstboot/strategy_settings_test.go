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
	"testing"
)

// The tests of this file check the name, priority, wipe passes, EFI path and
// platform policy of the strategy, and how it clears key bytes and wipes files.

// TestNewFirstbootSealStrategy verifies strategy construction and basic methods.
func TestNewFirstbootSealStrategy(t *testing.T) {
	s := NewFirstbootSealStrategy(nil, nil, testLogger())
	if s == nil {
		t.Fatal("expected non-nil strategy")
	}
	if s.Name() != "Firstboot-Seal" {
		t.Errorf("expected name Firstboot-Seal, got %s", s.Name())
	}
	if s.Priority() != 0 {
		t.Errorf("expected priority 0, got %d", s.Priority())
	}
}

// TestFirstbootSealStrategy_Install verifies Install is a no-op.
func TestFirstbootSealStrategy_Install(t *testing.T) {
	s := NewFirstbootSealStrategy(nil, nil, testLogger())
	err := s.Install(context.Background(), nil, nil)
	if err != nil {
		t.Errorf("expected nil error from Install, got %v", err)
	}
}

// TestFirstbootSealStrategy_GetSecureWipePasses verifies default wipe passes.
func TestFirstbootSealStrategy_GetSecureWipePasses(t *testing.T) {
	s := NewFirstbootSealStrategy(nil, nil, testLogger())
	passes := s.getSecureWipePasses()
	if passes != 1 {
		t.Errorf("expected 1 wipe pass, got %d", passes)
	}
}

// TestFirstbootSealStrategy_GetEFIPath verifies EFI path return.
func TestFirstbootSealStrategy_GetEFIPath(t *testing.T) {
	s := NewFirstbootSealStrategy(nil, nil, testLogger())
	path := s.getEFIPath()
	if path == "" {
		t.Error("expected non-empty EFI path")
	}
}

// TestFirstbootSealStrategy_GetPlatformPolicy_NilTPM verifies default platform policy.
func TestFirstbootSealStrategy_GetPlatformPolicy_NilTPM(t *testing.T) {
	executor := &Executor{
		tpm:    nil,
		logger: testLogger(),
		config: DefaultConfig(),
	}
	s := NewFirstbootSealStrategy(executor, nil, testLogger())

	policy := s.getPlatformPolicy()
	if !policy {
		t.Error("expected default platform policy to be true")
	}
}

// TestClearBytes verifies secure memory clearing.
func TestClearBytes(t *testing.T) {
	data := []byte{0x41, 0x42, 0x43, 0x44}
	clearBytes(data)
	for i, b := range data {
		if b != 0 {
			t.Errorf("expected byte %d to be 0, got %d", i, b)
		}
	}
}

// TestSecureWipeFile_NonexistentFile verifies error for missing file.
func TestSecureWipeFile_NonexistentFile(t *testing.T) {
	err := secureWipeFile("/nonexistent/path/file", 1)
	// secureWipeFile calls luks2.Wipe which returns error for nonexistent devices
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}
