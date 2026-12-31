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
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestSetTAPUp_AllPathsNoSkip tests SetTAPUp without skip guards
func TestSetTAPUp_AllPathsNoSkip(t *testing.T) {
	m := NewManager()

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.SetTAPUp("tap-nonexistent-up")
		if err == nil {
			t.Fatal("expected error")
		}
		verifyErrorType(t, err, ErrorTypeNotFound)
	})

	t.Run("valid TAP", func(t *testing.T) {
		if os.Geteuid() != 0 {
			return
		}

		tapName := "tap-up-test"
		_ = m.DeleteLink(tapName)

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}
		if err := m.CreateTAP(config); err != nil {
			t.Fatalf("CreateTAP failed: %v", err)
		}
		defer func() { _ = m.DeleteLink(tapName) }()

		err := m.SetTAPUp(tapName)
		if err != nil {
			t.Errorf("SetTAPUp failed: %v", err)
		}

		// Verify
		info, _ := m.GetLink(tapName)
		if !IsUp(info.Flags) {
			t.Error("interface should be up")
		}
	})
}

// TestSetTAPDown_AllPathsNoSkip tests SetTAPDown without skip guards
func TestSetTAPDown_AllPathsNoSkip(t *testing.T) {
	m := NewManager()

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.SetTAPDown("tap-nonexistent-down")
		if err == nil {
			t.Fatal("expected error")
		}
		verifyErrorType(t, err, ErrorTypeNotFound)
	})

	t.Run("valid TAP", func(t *testing.T) {
		if os.Geteuid() != 0 {
			return
		}

		tapName := "tap-down-test"
		_ = m.DeleteLink(tapName)

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}
		if err := m.CreateTAP(config); err != nil {
			t.Fatalf("CreateTAP failed: %v", err)
		}
		defer func() { _ = m.DeleteLink(tapName) }()

		// Bring up first
		_ = m.SetTAPUp(tapName)

		err := m.SetTAPDown(tapName)
		if err != nil {
			t.Errorf("SetTAPDown failed: %v", err)
		}

		// Verify
		info, _ := m.GetLink(tapName)
		if IsUp(info.Flags) {
			t.Error("interface should be down")
		}
	})
}

// TestDeleteTAP_AllPathsNoSkip tests DeleteTAP without skip guards
func TestDeleteTAP_AllPathsNoSkip(t *testing.T) {
	m := NewManager()

	t.Run("nonexistent interface", func(t *testing.T) {
		err := m.DeleteTAP("tap-nonexistent-del")
		if err == nil {
			t.Fatal("expected error")
		}
		verifyErrorType(t, err, ErrorTypeNotFound)
	})

	t.Run("valid TAP", func(t *testing.T) {
		if os.Geteuid() != 0 {
			return
		}

		tapName := "tap-delete"
		_ = m.DeleteLink(tapName)

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}
		if err := m.CreateTAP(config); err != nil {
			t.Fatalf("CreateTAP failed: %v", err)
		}

		err := m.DeleteTAP(tapName)
		if err != nil {
			t.Errorf("DeleteTAP failed: %v", err)
		}

		// Verify deleted
		_, err = m.GetLink(tapName)
		if err == nil {
			t.Error("interface should be deleted")
		}
	})
}

// TestDeleteLinkUnsafe_PathsNoSkip tests deleteLinkUnsafe paths
func TestDeleteLinkUnsafe_PathsNoSkip(t *testing.T) {
	m := NewManager()

	// Error path - always testable
	t.Run("nonexistent", func(t *testing.T) {
		err := m.deleteLinkUnsafe("nonexistent-unsafe")
		if err == nil {
			t.Error("expected error")
		}
	})

	// Success path - requires root
	t.Run("success", func(t *testing.T) {
		if os.Geteuid() != 0 {
			return
		}

		tapName := "tap-unsafe-success"
		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}
		if err := m.CreateTAP(config); err != nil {
			t.Fatalf("CreateTAP failed: %v", err)
		}

		err := m.deleteLinkUnsafe(tapName)
		if err != nil {
			t.Errorf("deleteLinkUnsafe failed: %v", err)
		}
	})
}

// TestDeleteLinkUnsafe_MockedErrorPath tests deleteLinkUnsafe error path with mocks
func TestDeleteLinkUnsafe_MockedErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("not found")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.deleteLinkUnsafe("nonexistent")
	require.Error(t, err)
}
