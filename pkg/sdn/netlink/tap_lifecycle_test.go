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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestCreateTAP_MultiQueue tests multi-queue TAP creation paths
func TestCreateTAP_MultiQueue(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("Link not found")
		},
		linkAddFn: func(link vnl.Link) error {
			tuntap, ok := link.(*vnl.Tuntap)
			require.True(t, ok)
			assert.True(t, (tuntap.Flags&vnl.TUNTAP_MULTI_QUEUE_DEFAULTS) != 0)
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:       "tap-mq-test",
		Owner:      1000,
		Group:      1000,
		MultiQueue: true,
		Persist:    false,
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}

// TestCreateTAP_AllOptions tests all configuration options
func TestCreateTAP_AllOptions(t *testing.T) {
	defer ResetNetlinkOps()

	callCount := 0
	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			callCount++
			if callCount == 1 {
				return nil, errors.New("Link not found")
			}
			tuntap := createTuntapLink(name, vnl.TUNTAP_MODE_TAP)
			tuntap.MTU = 1400
			return tuntap, nil
		},
		linkAddFn: func(link vnl.Link) error {
			tuntap, ok := link.(*vnl.Tuntap)
			require.True(t, ok)
			assert.True(t, (tuntap.Flags&vnl.TUNTAP_MULTI_QUEUE_DEFAULTS) != 0)
			assert.False(t, tuntap.NonPersist) // Persist = true means NonPersist = false
			return nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			assert.Equal(t, 1400, mtu)
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:       "tap-all-opts",
		Owner:      1000,
		Group:      1000,
		MultiQueue: true,
		Persist:    true,
		MTU:        1400,
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}

// TestListTAPs_WithMixedDevices tests ListTAPs with mixed device types
func TestListTAPs_WithMixedDevices(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkListFn: func() ([]vnl.Link, error) {
			return []vnl.Link{
				createDummyLink("lo"),
				createDummyLink("eth0"),
				createTuntapLink("tap-list-test", vnl.TUNTAP_MODE_TAP),
				createTuntapLink("tun-list-test", vnl.TUNTAP_MODE_TUN),
			}, nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	taps, err := m.ListTAPs()
	require.NoError(t, err)

	foundTAP := false
	foundTUN := false
	for _, tap := range taps {
		if tap.Name == "tap-list-test" {
			foundTAP = true
		}
		if tap.Name == "tun-list-test" {
			foundTUN = true
		}
	}

	assert.True(t, foundTAP, "Should find TAP device")
	assert.False(t, foundTUN, "Should not find TUN device in TAP list")
}

// TestCreateTAP_ZeroMTU tests TAP creation with zero MTU (default)
func TestCreateTAP_ZeroMTU(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("Link not found")
		},
		linkAddFn: func(link vnl.Link) error {
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:    "tap-zero-mtu",
		Owner:   1000,
		Group:   1000,
		MTU:     0, // Should skip MTU setting
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}

// TestCreateTAP_SuccessPathCoverage tests CreateTAP success path when running as root
func TestCreateTAP_SuccessPathCoverage(t *testing.T) {
	m := NewManager()
	tapName := "tap-cov-test"

	// Clean up any existing device
	_ = m.DeleteLink(tapName)

	config := &TAPConfig{
		Name:    tapName,
		Owner:   uint32(os.Getuid()),
		Group:   uint32(os.Getgid()),
		Persist: true,
	}

	err := m.CreateTAP(config)
	if os.Geteuid() == 0 {
		// As root: should succeed (covers lines 30-32, 55-81)
		if err != nil {
			t.Fatalf("CreateTAP failed as root: %v", err)
		}
		// Verify it was created
		tapInfo, getErr := m.GetTAP(tapName)
		if getErr != nil {
			t.Fatalf("GetTAP failed: %v", getErr)
		}
		if tapInfo.Name != tapName {
			t.Errorf("name = %s, want %s", tapInfo.Name, tapName)
		}
		// Clean up
		if delErr := m.DeleteLink(tapName); delErr != nil {
			t.Logf("Warning: cleanup failed: %v", delErr)
		}
	} else {
		// As non-root: should get permission or create failed error
		if err == nil {
			t.Error("expected error as non-root")
		}
		assertErrorTypeAnyHelper(t, err, ErrorTypePermission, ErrorTypeCreateFailed)
	}
}

// TestCreateTAP_WithMTUCoverage tests CreateTAP with custom MTU
func TestCreateTAP_WithMTUCoverage(t *testing.T) {
	m := NewManager()
	tapName := "tap-mtu-cov"

	// Clean up any existing device
	_ = m.DeleteLink(tapName)

	config := &TAPConfig{
		Name:    tapName,
		Owner:   uint32(os.Getuid()),
		Group:   uint32(os.Getgid()),
		MTU:     9000, // Jumbo frames
		Persist: true,
	}

	err := m.CreateTAP(config)
	if os.Geteuid() == 0 {
		// As root: should succeed (covers MTU setting path lines 66-81)
		if err != nil {
			t.Fatalf("CreateTAP with MTU failed as root: %v", err)
		}
		// Verify MTU was set
		tapInfo, getErr := m.GetTAP(tapName)
		if getErr != nil {
			t.Fatalf("GetTAP failed: %v", getErr)
		}
		if tapInfo.MTU != 9000 {
			t.Errorf("MTU = %d, want 9000", tapInfo.MTU)
		}
		// Clean up
		if delErr := m.DeleteLink(tapName); delErr != nil {
			t.Logf("Warning: cleanup failed: %v", delErr)
		}
	} else if err == nil {
		// As non-root: should get permission or create failed error
		t.Error("expected error as non-root")
	}
}

// TestCreateTAP_WithMultiQueueCoverage tests CreateTAP with multi-queue enabled
func TestCreateTAP_WithMultiQueueCoverage(t *testing.T) {
	m := NewManager()
	tapName := "tap-mq-cov"

	// Clean up any existing device
	_ = m.DeleteLink(tapName)

	config := &TAPConfig{
		Name:       tapName,
		Owner:      uint32(os.Getuid()),
		Group:      uint32(os.Getgid()),
		MultiQueue: true,
		Persist:    true,
	}

	err := m.CreateTAP(config)
	if os.Geteuid() == 0 {
		// As root: should succeed (covers multi-queue path lines 49-52)
		if err != nil {
			t.Fatalf("CreateTAP with multi-queue failed as root: %v", err)
		}
		// Clean up
		if delErr := m.DeleteLink(tapName); delErr != nil {
			t.Logf("Warning: cleanup failed: %v", delErr)
		}
	} else if err == nil {
		// As non-root: should get permission or create failed error
		t.Error("expected error as non-root")
	}
}

// TestListTAPs_WithDevicesCoverage tests ListTAPs when TAP devices exist
func TestListTAPs_WithDevicesCoverage(t *testing.T) {
	m := NewManager()
	tapName := "tap-list-cov"

	// Clean up any existing device
	_ = m.DeleteLink(tapName)

	// First, list without any TAP we created
	taps1, err := m.ListTAPs()
	if err != nil {
		t.Fatalf("ListTAPs failed: %v", err)
	}
	initialCount := len(taps1)

	if os.Geteuid() == 0 {
		// Create a TAP device to list
		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}
		createErr := m.CreateTAP(config)
		if createErr != nil {
			t.Fatalf("CreateTAP failed: %v", createErr)
		}
		defer func() {
			_ = m.DeleteLink(tapName)
		}()

		// List again - should include our TAP (covers iteration lines 144-150)
		taps2, listErr := m.ListTAPs()
		if listErr != nil {
			t.Fatalf("ListTAPs after create failed: %v", listErr)
		}
		if len(taps2) != initialCount+1 {
			t.Errorf("TAP count = %d, want %d", len(taps2), initialCount+1)
		}
		// Find our TAP
		found := false
		for _, tap := range taps2 {
			if tap.Name == tapName {
				found = true
				break
			}
		}
		if !found {
			t.Error("created TAP not found in list")
		}
	}
}

// TestGetTAP_WithTUNDeviceCoverage tests GetTAP returns error for TUN device
func TestGetTAP_WithTUNDeviceCoverage(t *testing.T) {
	if os.Geteuid() != 0 {
		// Without root, test the "not a TAP" path using loopback
		m := NewManager()
		_, err := m.GetTAP("lo")
		if err == nil {
			t.Error("expected error for non-TAP device")
		}
		assertErrorTypeHelper(t, err, ErrorTypeSetupFailed)
		return
	}

	// With root, create an actual TUN device to test the TUN check (line 127)
	m := NewManager()
	tunName := "tun-cov-test"

	// Create a TUN device
	tun := &vnl.Tuntap{
		LinkAttrs: vnl.LinkAttrs{
			Name: tunName,
		},
		Mode:       vnl.TUNTAP_MODE_TUN,
		Flags:      vnl.TUNTAP_DEFAULTS,
		Owner:      uint32(os.Getuid()),
		Group:      uint32(os.Getgid()),
		NonPersist: false,
	}

	addErr := vnl.LinkAdd(tun)
	if addErr != nil {
		t.Fatalf("failed to create TUN device: %v", addErr)
	}
	defer func() {
		link, _ := vnl.LinkByName(tunName)
		if link != nil {
			_ = vnl.LinkDel(link)
		}
	}()

	// Try to get it as TAP - should fail with "is TUN" error (covers line 127)
	_, err := m.GetTAP(tunName)
	if err == nil {
		t.Error("expected error for TUN device")
	}
	assertErrorTypeHelper(t, err, ErrorTypeSetupFailed)
	if errStr := err.Error(); errStr == "" {
		t.Error("error message is empty")
	}
}

// TestDeleteLinkUnsafe_ErrorPathCoverage tests deleteLinkUnsafe error handling
func TestDeleteLinkUnsafe_ErrorPathCoverage(t *testing.T) {
	m := NewManager()
	// This exercises the error path where LinkByName fails (line 185-186)
	err := m.deleteLinkUnsafe("nonexistent-tap-cov-xyz")
	if err == nil {
		t.Error("expected error for nonexistent interface")
	}
}

// TestDeleteLinkUnsafe_SuccessPathCoverage tests deleteLinkUnsafe success path
func TestDeleteLinkUnsafe_SuccessPathCoverage(t *testing.T) {
	if os.Geteuid() != 0 {
		// Without root, just verify the method exists and handles errors
		m := NewManager()
		err := m.deleteLinkUnsafe("nonexistent-cov-99")
		if err == nil {
			t.Error("expected error")
		}
		return
	}

	// With root, create and delete a TAP to exercise success path (line 188)
	m := NewManager()
	tapName := "tap-unsafe-cov"

	// Create TAP
	config := &TAPConfig{
		Name:    tapName,
		Owner:   uint32(os.Getuid()),
		Group:   uint32(os.Getgid()),
		Persist: true,
	}
	if err := m.CreateTAP(config); err != nil {
		t.Fatalf("CreateTAP failed: %v", err)
	}

	// Delete using deleteLinkUnsafe
	err := m.deleteLinkUnsafe(tapName)
	if err != nil {
		t.Errorf("deleteLinkUnsafe failed: %v", err)
	}

	// Verify deletion
	_, getErr := m.GetLink(tapName)
	if getErr == nil {
		t.Error("interface should be deleted")
	}
}

// TestTuntapToTAPInfo_AllCombinationsCoverage tests tuntapToTAPInfo with various configurations
func TestTuntapToTAPInfo_AllCombinationsCoverage(t *testing.T) {
	tests := []struct {
		name        string
		flags       vnl.TuntapFlag
		nonPersist  bool
		wantMQ      bool
		wantPersist bool
	}{
		{
			name:        "default flags, persist",
			flags:       vnl.TUNTAP_DEFAULTS,
			nonPersist:  false,
			wantMQ:      false,
			wantPersist: true,
		},
		{
			name:        "multi-queue enabled, non-persist",
			flags:       vnl.TUNTAP_MULTI_QUEUE,
			nonPersist:  true,
			wantMQ:      true,
			wantPersist: false,
		},
		{
			name:        "multi-queue defaults, persist",
			flags:       vnl.TUNTAP_MULTI_QUEUE_DEFAULTS,
			nonPersist:  false,
			wantMQ:      true,
			wantPersist: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tuntap := &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index:     1,
					Name:      "tap0",
					OperState: vnl.OperUp,
				},
				Mode:       vnl.TUNTAP_MODE_TAP,
				Flags:      tt.flags,
				Owner:      1000,
				Group:      1000,
				NonPersist: tt.nonPersist,
			}

			info := tuntapToTAPInfo(tuntap)
			if info == nil {
				t.Fatal("returned nil")
			}
			if info.MultiQueue != tt.wantMQ {
				t.Errorf("MultiQueue = %v, want %v", info.MultiQueue, tt.wantMQ)
			}
			if info.Persist != tt.wantPersist {
				t.Errorf("Persist = %v, want %v", info.Persist, tt.wantPersist)
			}
			if info.Owner != 1000 {
				t.Errorf("Owner = %d, want 1000", info.Owner)
			}
			if info.Group != 1000 {
				t.Errorf("Group = %d, want 1000", info.Group)
			}
		})
	}
}
