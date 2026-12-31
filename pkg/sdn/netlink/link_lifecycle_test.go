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

package netlink

import (
	"net"
	"os"
	"testing"

	vnl "github.com/vishvananda/netlink"
)

// TestSetLinkUp_AllBranches tests SetLinkUp exercising all reachable branches
// Without root: exercises invalid name, not found, and permission error paths
// With root: additionally exercises success path
func TestSetLinkUp_AllBranches(t *testing.T) {
	m := NewManager()

	// Always run: invalid name (covered)
	t.Run("empty name", func(t *testing.T) {
		err := m.SetLinkUp("")
		if err == nil {
			t.Error("expected error for empty name")
		}
		assertErrorTypeHelper(t, err, ErrorTypeInvalidName)
	})

	// Always run: not found (covered)
	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.SetLinkUp("nonexistent-if-9999")
		if err == nil {
			t.Error("expected error for nonexistent interface")
		}
		assertErrorTypeHelper(t, err, ErrorTypeNotFound)
	})

	// Test with loopback - behavior depends on privileges
	t.Run("loopback interface", func(t *testing.T) {
		err := m.SetLinkUp("lo")
		if os.Geteuid() == 0 {
			// As root: should succeed (covers success path line 78)
			if err != nil {
				t.Errorf("SetLinkUp(lo) failed as root: %v", err)
			}
		} else {
			// As non-root: should get permission error (already covered)
			if err == nil {
				t.Error("expected permission error as non-root")
			}
			assertErrorTypeHelper(t, err, ErrorTypePermission)
		}
	})
}

// TestSetLinkDown_AllBranches tests SetLinkDown exercising all reachable branches
func TestSetLinkDown_AllBranches(t *testing.T) {
	m := NewManager()

	t.Run("empty name", func(t *testing.T) {
		err := m.SetLinkDown("")
		if err == nil {
			t.Error("expected error for empty name")
		}
		assertErrorTypeHelper(t, err, ErrorTypeInvalidName)
	})

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.SetLinkDown("nonexistent-if-8888")
		if err == nil {
			t.Error("expected error for nonexistent interface")
		}
		assertErrorTypeHelper(t, err, ErrorTypeNotFound)
	})

	// As non-root with loopback: permission error
	// As root: success path (line 105)
	t.Run("loopback interface", func(t *testing.T) {
		err := m.SetLinkDown("lo")
		if os.Geteuid() == 0 {
			// As root: should succeed
			if err != nil {
				t.Errorf("SetLinkDown(lo) failed as root: %v", err)
			}
			// Bring it back up for other tests
			if restoreErr := m.SetLinkUp("lo"); restoreErr != nil {
				t.Logf("Warning: failed to restore loopback: %v", restoreErr)
			}
		} else {
			// As non-root: permission error
			if err == nil {
				t.Error("expected permission error as non-root")
			}
			assertErrorTypeHelper(t, err, ErrorTypePermission)
		}
	})
}

// TestSetLinkMTU_AllBranches tests SetLinkMTU exercising all reachable branches
func TestSetLinkMTU_AllBranches(t *testing.T) {
	m := NewManager()

	t.Run("empty name", func(t *testing.T) {
		err := m.SetLinkMTU("", 1500)
		if err == nil {
			t.Error("expected error for empty name")
		}
		assertErrorTypeHelper(t, err, ErrorTypeInvalidName)
	})

	t.Run("mtu too small", func(t *testing.T) {
		err := m.SetLinkMTU("lo", 67)
		if err == nil {
			t.Error("expected error for MTU too small")
		}
		assertErrorTypeHelper(t, err, ErrorTypeSetupFailed)
	})

	t.Run("mtu too large", func(t *testing.T) {
		err := m.SetLinkMTU("lo", 65537)
		if err == nil {
			t.Error("expected error for MTU too large")
		}
		assertErrorTypeHelper(t, err, ErrorTypeSetupFailed)
	})

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.SetLinkMTU("nonexistent-if-7777", 1500)
		if err == nil {
			t.Error("expected error for nonexistent interface")
		}
		assertErrorTypeHelper(t, err, ErrorTypeNotFound)
	})

	// With root: exercises success path (line 136)
	// Without root: exercises permission error
	t.Run("loopback interface", func(t *testing.T) {
		// Get current MTU to restore later
		info, infoErr := m.GetLink("lo")
		if infoErr != nil {
			t.Fatalf("GetLink(lo) failed: %v", infoErr)
		}
		origMTU := info.MTU

		// Try to set MTU
		err := m.SetLinkMTU("lo", 65535)
		if os.Geteuid() == 0 {
			// As root: should succeed
			if err != nil {
				t.Errorf("SetLinkMTU(lo) failed as root: %v", err)
			} else {
				// Restore original MTU
				if restoreErr := m.SetLinkMTU("lo", origMTU); restoreErr != nil {
					t.Logf("Warning: failed to restore loopback MTU: %v", restoreErr)
				}
			}
		} else {
			// As non-root: permission error
			if err == nil {
				t.Error("expected permission error as non-root")
			}
			assertErrorTypeHelper(t, err, ErrorTypePermission)
		}
	})
}

// TestDeleteLink_AllBranches tests DeleteLink exercising all reachable branches
func TestDeleteLink_AllBranches(t *testing.T) {
	m := NewManager()

	t.Run("empty name", func(t *testing.T) {
		err := m.DeleteLink("")
		if err == nil {
			t.Error("expected error for empty name")
		}
		assertErrorTypeHelper(t, err, ErrorTypeInvalidName)
	})

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.DeleteLink("nonexistent-if-6666")
		if err == nil {
			t.Error("expected error for nonexistent interface")
		}
		assertErrorTypeHelper(t, err, ErrorTypeNotFound)
	})

	// Cannot test successful delete without root AND a deletable interface
	// Loopback cannot be deleted, so we test the permission path
	t.Run("loopback interface", func(t *testing.T) {
		err := m.DeleteLink("lo")
		if err == nil {
			t.Error("expected error when deleting loopback")
		}
		// Without root: permission error
		// With root: still fails (loopback is special, cannot be deleted)
		// Either way, we get an error - covers the error branch
		if os.Geteuid() != 0 {
			assertErrorTypeHelper(t, err, ErrorTypePermission)
		}
	})
}

// TestLinkToInfo_AllOperStatesCoverage tests linkToInfo with all operational states
func TestLinkToInfo_AllOperStatesCoverage(t *testing.T) {
	tests := []struct {
		name      string
		operState vnl.LinkOperState
		want      LinkState
	}{
		{"OperUp", vnl.OperUp, LinkStateUp},
		{"OperDown", vnl.OperDown, LinkStateDown},
		{"OperUnknown", vnl.OperUnknown, LinkStateUnknown},
		{"OperNotPresent", vnl.OperNotPresent, LinkStateUnknown},
		{"OperLowerLayerDown", vnl.OperLowerLayerDown, LinkStateUnknown},
		{"OperTesting", vnl.OperTesting, LinkStateUnknown},
		{"OperDormant", vnl.OperDormant, LinkStateUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := &vnl.Dummy{
				LinkAttrs: vnl.LinkAttrs{
					Index:     1,
					Name:      "test",
					OperState: tt.operState,
				},
			}
			info := linkToInfo(link)
			if info.OperState != tt.want {
				t.Errorf("OperState = %v, want %v", info.OperState, tt.want)
			}
		})
	}
}

// TestLinkToInfo_HardwareAddrCoverage tests linkToInfo hardware address handling
func TestLinkToInfo_HardwareAddrCoverage(t *testing.T) {
	tests := []struct {
		name   string
		hwAddr net.HardwareAddr
		want   string
	}{
		{"nil", nil, ""},
		{"empty", net.HardwareAddr{}, ""},
		{"valid MAC", net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, "aa:bb:cc:dd:ee:ff"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link := &vnl.Dummy{
				LinkAttrs: vnl.LinkAttrs{
					Index:        1,
					Name:         "test",
					HardwareAddr: tt.hwAddr,
				},
			}
			info := linkToInfo(link)
			if info.HardwareAddr != tt.want {
				t.Errorf("HardwareAddr = %q, want %q", info.HardwareAddr, tt.want)
			}
		})
	}
}

// Helper function to assert error type (named to avoid conflict with other test files)
func assertErrorTypeHelper(t *testing.T, err error, expected ErrorType) {
	t.Helper()
	if err == nil {
		t.Error("expected error, got nil")
		return
	}
	netlinkErr, ok := err.(*NetlinkError)
	if !ok {
		t.Errorf("expected *NetlinkError, got %T", err)
		return
	}
	if netlinkErr.Type != expected {
		t.Errorf("error type = %v, want %v", netlinkErr.Type, expected)
	}
}

// Helper function to assert error type is one of several
func assertErrorTypeAnyHelper(t *testing.T, err error, expected ...ErrorType) {
	t.Helper()
	if err == nil {
		t.Error("expected error, got nil")
		return
	}
	netlinkErr, ok := err.(*NetlinkError)
	if !ok {
		t.Errorf("expected *NetlinkError, got %T", err)
		return
	}
	for _, exp := range expected {
		if netlinkErr.Type == exp {
			return
		}
	}
	t.Errorf("error type = %v, want one of %v", netlinkErr.Type, expected)
}
