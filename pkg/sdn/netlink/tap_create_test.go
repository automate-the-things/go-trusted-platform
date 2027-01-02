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
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestCreateTAP_InvalidConfig_AllCases tests all validation failures
func TestCreateTAP_InvalidConfig_AllCases(t *testing.T) {
	m := NewManager()

	tests := []struct {
		name    string
		config  *TAPConfig
		errType ErrorType
		errMsg  string
	}{
		{
			name: "empty name",
			config: &TAPConfig{
				Name: "",
			},
			errType: ErrorTypeInvalidName,
			errMsg:  "empty name",
		},
		{
			name: "name too long - 16 chars",
			config: &TAPConfig{
				Name: "1234567890123456",
			},
			errType: ErrorTypeInvalidName,
			errMsg:  "too long",
		},
		{
			name: "name too long - 20 chars",
			config: &TAPConfig{
				Name: "12345678901234567890",
			},
			errType: ErrorTypeInvalidName,
			errMsg:  "too long",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.CreateTAP(tt.config)
			require.Error(t, err)

			var netlinkErr *NetlinkError
			if ne, ok := err.(*NetlinkError); ok {
				netlinkErr = ne
			}
			require.NotNil(t, netlinkErr)
			assert.Equal(t, tt.errType, netlinkErr.Type)
			if tt.errMsg != "" {
				assert.Contains(t, err.Error(), tt.errMsg)
			}
		})
	}
}

// TestCreateTAP_AllPathsNoSkip tests all CreateTAP paths without skip guards
func TestCreateTAP_AllPathsNoSkip(t *testing.T) {
	m := NewManager()

	// Test validation errors (always fails regardless of root)
	t.Run("empty name validation", func(t *testing.T) {
		config := &TAPConfig{Name: ""}
		err := m.CreateTAP(config)
		if err == nil {
			t.Fatal("expected error for empty name")
		}
		verifyErrorType(t, err, ErrorTypeInvalidName)
	})

	t.Run("name too long validation", func(t *testing.T) {
		config := &TAPConfig{Name: "1234567890123456"} // 16 chars
		err := m.CreateTAP(config)
		if err == nil {
			t.Fatal("expected error for name too long")
		}
		verifyErrorType(t, err, ErrorTypeInvalidName)
	})

	// Test actual creation - behavior depends on privileges
	t.Run("valid config", func(t *testing.T) {
		tapName := "tap-no-skip"
		_ = m.DeleteLink(tapName) // cleanup any existing

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}

		err := m.CreateTAP(config)
		if os.Geteuid() == 0 {
			// Root: should succeed
			if err != nil {
				t.Errorf("CreateTAP failed as root: %v", err)
			}
			_ = m.DeleteLink(tapName) // cleanup
		} else if err == nil {
			// Non-root: should fail with permission or create error
			t.Error("expected permission error as non-root")
		}
	})

	// Test already exists - requires root to test properly
	t.Run("already exists", func(t *testing.T) {
		tapName := "tap-exists"
		_ = m.DeleteLink(tapName)

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			Persist: true,
		}

		if os.Geteuid() == 0 {
			// Create first
			err := m.CreateTAP(config)
			if err != nil {
				t.Fatalf("first CreateTAP failed: %v", err)
			}
			defer func() { _ = m.DeleteLink(tapName) }()

			// Try to create again - should fail with already exists
			err = m.CreateTAP(config)
			if err == nil {
				t.Fatal("expected already exists error")
			}
			verifyErrorType(t, err, ErrorTypeAlreadyExists)
		} else {
			// Non-root: just verify we get an error
			err := m.CreateTAP(config)
			if err == nil {
				t.Error("expected error as non-root")
			}
		}
	})

	// Test with MTU setting
	t.Run("with custom MTU", func(t *testing.T) {
		tapName := "tap-mtu"
		_ = m.DeleteLink(tapName)

		config := &TAPConfig{
			Name:    tapName,
			Owner:   uint32(os.Getuid()),
			Group:   uint32(os.Getgid()),
			MTU:     9000,
			Persist: true,
		}

		err := m.CreateTAP(config)
		if os.Geteuid() == 0 {
			// Root: should succeed and MTU should be set
			if err != nil {
				t.Errorf("CreateTAP with MTU failed: %v", err)
			} else {
				// Verify MTU
				info, getErr := m.GetTAP(tapName)
				if getErr != nil {
					t.Errorf("GetTAP failed: %v", getErr)
				} else if info.MTU != 9000 {
					t.Errorf("MTU = %d, want 9000", info.MTU)
				}
				_ = m.DeleteLink(tapName)
			}
		} else {
			// Non-root: expect error
			if err == nil {
				t.Error("expected error as non-root")
			}
		}
	})

	// Test multi-queue
	t.Run("with multi-queue", func(t *testing.T) {
		tapName := "tap-mqtest"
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
			// Root: should succeed
			if err != nil {
				t.Errorf("CreateTAP with multi-queue failed: %v", err)
			}
			_ = m.DeleteLink(tapName)
		} else if err == nil {
			// Non-root: expect error
			t.Error("expected error as non-root")
		}
	})
}

// TestCreateTAPSimple_AllPathsNoSkip tests CreateTAPSimple without skip guards
func TestCreateTAPSimple_AllPathsNoSkip(t *testing.T) {
	m := NewManager()

	tapName := "tap-simple"
	_ = m.DeleteLink(tapName)

	err := m.CreateTAPSimple(tapName, uint32(os.Getuid()), uint32(os.Getgid()))
	if os.Geteuid() == 0 {
		if err != nil {
			t.Errorf("CreateTAPSimple failed: %v", err)
		}
		_ = m.DeleteLink(tapName)
	} else if err == nil {
		t.Error("expected error as non-root")
	}
}

// Helper to verify error type
func verifyErrorType(t *testing.T, err error, expected ErrorType) {
	t.Helper()
	if err == nil {
		t.Error("expected error")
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

// TestCreateTAP_AllConfigCombinations tests various config combinations using mocks
func TestCreateTAP_AllConfigCombinations(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()

	tests := []struct {
		name       string
		tapName    string
		multiQueue bool
		persist    bool
		mtu        int
	}{
		{"mq persist", "tap-mqp", true, true, 0},
		{"mq nopersist", "tap-mqnp", true, false, 0},
		{"nomq persist", "tap-nmqp", false, true, 0},
		{"nomq nopersist", "tap-nmqnp", false, false, 0},
		{"with mtu", "tap-mtu1", false, true, 1400},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var created bool
			var setMTU int

			mock := &mockNetlinkOps{
				linkByNameFn: func(name string) (vnl.Link, error) {
					if !created {
						return nil, errors.New("Link not found")
					}
					mtu := 1500
					if setMTU > 0 {
						mtu = setMTU
					}
					return &vnl.Tuntap{
						LinkAttrs: vnl.LinkAttrs{
							Index: 1,
							Name:  name,
							MTU:   mtu,
						},
						Mode: vnl.TUNTAP_MODE_TAP,
						Flags: func() vnl.TuntapFlag {
							if tt.multiQueue {
								return vnl.TUNTAP_MULTI_QUEUE
							} else {
								return 0
							}
						}(),
						Owner:      1000,
						Group:      1000,
						NonPersist: !tt.persist,
					}, nil
				},
				linkAddFn: func(link vnl.Link) error {
					created = true
					return nil
				},
				linkSetMTUFn: func(link vnl.Link, mtu int) error {
					setMTU = mtu
					return nil
				},
				linkDelFn: func(link vnl.Link) error {
					created = false
					return nil
				},
			}
			SetNetlinkOps(mock)

			config := &TAPConfig{
				Name:       tt.tapName,
				Owner:      1000,
				Group:      1000,
				MultiQueue: tt.multiQueue,
				Persist:    tt.persist,
				MTU:        tt.mtu,
			}

			err := m.CreateTAP(config)
			require.NoError(t, err)

			// Verify
			info, err := m.GetTAP(tt.tapName)
			require.NoError(t, err)
			assert.Equal(t, tt.tapName, info.Name)
			if tt.mtu > 0 {
				assert.Equal(t, tt.mtu, info.MTU)
			}
		})
	}
}

// TestCreateTAP_MTUFailureCleanup tests MTU failure cleanup using mocks
func TestCreateTAP_MTUFailureCleanup(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()
	tapName := "tap-cleanup"
	var cleaned bool
	callCount := 0

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			callCount++
			if callCount == 1 {
				return nil, errors.New("Link not found")
			}
			return &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
				},
				Mode: vnl.TUNTAP_MODE_TAP,
			}, nil
		},
		linkAddFn: func(link vnl.Link) error {
			return nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			return errors.New("invalid MTU: too large")
		},
		linkDelFn: func(link vnl.Link) error {
			cleaned = true
			return nil
		},
	}
	SetNetlinkOps(mock)

	// Try to create with extremely large MTU
	config := &TAPConfig{
		Name:    tapName,
		Owner:   1000,
		Group:   1000,
		MTU:     5000000, // Will fail
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.Error(t, err)
	assert.True(t, cleaned, "Device should be cleaned up after MTU failure")
}

// TestCreateTAP_PermissionErrorPath tests permission error detection in CreateTAP
func TestCreateTAP_PermissionErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("Link not found")
		},
		linkAddFn: func(link vnl.Link) error {
			return syscall.EPERM
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:    "tap-perm",
		Owner:   1000,
		Group:   1000,
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
}

// TestCreateTAP_GetLinkAfterCreateFailure tests the error path where
// getting the link fails after creation
func TestCreateTAP_GetLinkAfterCreateFailure(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			// Always return not found - simulates failure to lookup after create
			return nil, errors.New("Link not found")
		},
		linkAddFn: func(link vnl.Link) error {
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:       "tap-get-fail",
		Owner:      1000,
		Group:      1000,
		MultiQueue: true,
		Persist:    false,
		MTU:        1400, // Will try to set MTU
	}

	err := m.CreateTAP(config)
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
}

// TestCreateTAP_ExistsErrorAfterCheck tests the exists error path in LinkAdd
func TestCreateTAP_ExistsErrorAfterCheck(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			// Device already exists
			return createTuntapLink(name, vnl.TUNTAP_MODE_TAP), nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:    "tap-exists",
		Owner:   1000,
		Group:   1000,
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

// TestCreateTAP_MassiveInvalidMTU tests MTU failure cleanup path
func TestCreateTAP_MassiveInvalidMTU(t *testing.T) {
	defer ResetNetlinkOps()

	callCount := 0
	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			callCount++
			if callCount == 1 {
				return nil, errors.New("Link not found")
			}
			return createTuntapLink(name, vnl.TUNTAP_MODE_TAP), nil
		},
		linkAddFn: func(link vnl.Link) error {
			return nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			return syscall.EINVAL // Invalid MTU
		},
		linkDelFn: func(link vnl.Link) error {
			return nil // Cleanup succeeds
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:    "tap-badmtu2",
		Owner:   1000,
		Group:   1000,
		MTU:     2000000, // Extremely large
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.Error(t, err)
}

// TestCreateTAP_CreateSuccessPath tests successful TAP creation
func TestCreateTAP_CreateSuccessPath(t *testing.T) {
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
		Name:    "tap-create",
		Owner:   1000,
		Group:   1000,
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}

// TestCreateTAP_NonPersistentWithoutMTU tests creating non-persistent TAP
func TestCreateTAP_NonPersistentWithoutMTU(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("Link not found")
		},
		linkAddFn: func(link vnl.Link) error {
			tuntap, ok := link.(*vnl.Tuntap)
			require.True(t, ok)
			assert.True(t, tuntap.NonPersist)
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:       "tap-nonpers",
		Owner:      1000,
		Group:      1000,
		MultiQueue: false,
		Persist:    false, // Non-persistent
		MTU:        0,     // No MTU setting
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}

// TestCreateTAP_WithVerySmallMTU tests small but valid MTU
func TestCreateTAP_WithVerySmallMTU(t *testing.T) {
	defer ResetNetlinkOps()

	callCount := 0
	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			callCount++
			if callCount == 1 {
				return nil, errors.New("Link not found")
			}
			tuntap := createTuntapLink(name, vnl.TUNTAP_MODE_TAP)
			tuntap.MTU = 576
			return tuntap, nil
		},
		linkAddFn: func(link vnl.Link) error {
			return nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			assert.Equal(t, 576, mtu)
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	config := &TAPConfig{
		Name:    "tap-smallmtu",
		Owner:   1000,
		Group:   1000,
		MTU:     576, // Minimum for IPv4
		Persist: true,
	}

	err := m.CreateTAP(config)
	require.NoError(t, err)
}
