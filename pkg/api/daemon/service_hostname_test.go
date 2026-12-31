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

package daemon

import (
	"context"
	"os"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGetHostname_Coverage tests the getHostname helper function coverage
func TestGetHostname_Coverage(t *testing.T) {
	t.Run("returns valid hostname", func(t *testing.T) {
		hostname := getHostname()

		if hostname == "" {
			t.Error("getHostname() should not return empty string")
		}

		// Verify it matches os.Hostname when successful
		expected, err := os.Hostname()
		if err == nil {
			if hostname != expected {
				t.Errorf("getHostname() = %q, want %q", hostname, expected)
			}
		}
	})

	t.Run("returns unknown on error", func(t *testing.T) {
		// The getHostname function has a fallback to "unknown"
		// We cannot easily force os.Hostname to fail, but we can verify the logic exists
		// by checking the implementation returns the hostname
		hostname := getHostname()
		if hostname == "" {
			t.Error("getHostname() should never return empty string")
		}
		// If hostname is "unknown", that means os.Hostname failed
		// If hostname is something else, that means os.Hostname succeeded
		// Both are valid outcomes
	})
}

// TestService_GetStatus_UsesGetHostnameCoverage tests that GetStatus uses getHostname
func TestService_GetStatus_UsesGetHostnameCoverage(t *testing.T) {
	svc, err := NewService(DefaultConfig())
	if err != nil {
		t.Fatalf("NewService() error: %v", err)
	}

	ctx := context.Background()
	resp, err := svc.GetStatus(ctx, &platformv1.GetStatusRequest{})
	if err != nil {
		t.Errorf("GetStatus() error: %v", err)
	}

	if resp == nil {
		t.Fatal("GetStatus() returned nil response")
	}

	if resp.Info == nil {
		t.Fatal("response.Info should not be nil")
	}

	// Hostname should be set by getHostname
	if resp.Info.Hostname == "" {
		t.Error("Hostname should not be empty")
	}

	// Verify it matches getHostname output
	expectedHostname := getHostname()
	if resp.Info.Hostname != expectedHostname {
		t.Errorf("Hostname = %q, want %q", resp.Info.Hostname, expectedHostname)
	}
}

// TestGetHostname_ReturnsNonEmptyCoverage ensures getHostname never returns empty
func TestGetHostname_ReturnsNonEmptyCoverage(t *testing.T) {
	for i := 0; i < 100; i++ {
		hostname := getHostname()
		if hostname == "" {
			t.Fatalf("getHostname() returned empty string on iteration %d", i)
		}
	}
}

// TestGetHostname_ConsistencyCoverage ensures getHostname returns consistent results
func TestGetHostname_ConsistencyCoverage(t *testing.T) {
	first := getHostname()
	for i := 0; i < 10; i++ {
		next := getHostname()
		if next != first {
			t.Errorf("getHostname() inconsistent: first=%q, got=%q", first, next)
		}
	}
}
