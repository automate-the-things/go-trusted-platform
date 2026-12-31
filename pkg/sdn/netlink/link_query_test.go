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
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestGetLink_AllErrorConditions tests all error paths in GetLink
func TestGetLink_AllErrorConditions(t *testing.T) {
	m := NewManager()

	tests := []struct {
		name    string
		ifName  string
		errType ErrorType
	}{
		{
			name:    "empty interface name",
			ifName:  "",
			errType: ErrorTypeInvalidName,
		},
		{
			name:    "nonexistent interface",
			ifName:  "nonexist-get-if-654",
			errType: ErrorTypeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := m.GetLink(tt.ifName)
			require.Error(t, err)

			var netlinkErr *NetlinkError
			if ne, ok := err.(*NetlinkError); ok {
				netlinkErr = ne
			}
			require.NotNil(t, netlinkErr)
			assert.Equal(t, tt.errType, netlinkErr.Type)
		})
	}
}

// TestListLinks_Success tests ListLinks success path
func TestListLinks_Success(t *testing.T) {
	m := NewManager()

	links, err := m.ListLinks()
	require.NoError(t, err)
	require.NotNil(t, links)
	assert.Greater(t, len(links), 0, "Should have at least loopback")

	// Verify each link has valid fields
	for _, link := range links {
		assert.Greater(t, link.Index, 0, "Index should be positive")
		assert.NotEmpty(t, link.Name, "Name should not be empty")
		assert.NotEmpty(t, link.Type, "Type should not be empty")
	}
}

// TestFlagHelpers_Comprehensive tests all flag helper functions comprehensively
func TestFlagHelpers_Comprehensive(t *testing.T) {
	t.Run("IsFlagSet - all combinations", func(t *testing.T) {
		// Test various flag combinations
		assert.True(t, IsFlagSet(0x1, 0x1))
		assert.True(t, IsFlagSet(0x3, 0x1))
		assert.True(t, IsFlagSet(0x3, 0x2))
		assert.False(t, IsFlagSet(0x1, 0x2))
		assert.False(t, IsFlagSet(0x0, 0x1))
	})

	t.Run("IsUp - comprehensive", func(t *testing.T) {
		assert.True(t, IsUp(0x1))
		assert.True(t, IsUp(0x1003))
		assert.False(t, IsUp(0x0))
		assert.False(t, IsUp(0x1000))
	})

	t.Run("IsRunning - comprehensive", func(t *testing.T) {
		assert.True(t, IsRunning(uint32(net.FlagRunning)))
		assert.True(t, IsRunning(0x1000|uint32(net.FlagRunning)))
		assert.False(t, IsRunning(0x0))
		assert.False(t, IsRunning(0x3))
	})
}

// TestGetLink_AllErrorPaths tests all error paths in GetLink
func TestGetLink_AllErrorPaths(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()

	t.Run("empty name", func(t *testing.T) {
		_, err := m.GetLink("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid")
	})

	t.Run("not found", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkByNameFn: func(name string) (vnl.Link, error) {
				return nil, errors.New("Link not found")
			},
		}
		SetNetlinkOps(mock)

		_, err := m.GetLink("extremely-unlikely-interface-name-999")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("success - loopback", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkByNameFn: func(name string) (vnl.Link, error) {
				return &vnl.Dummy{
					LinkAttrs: vnl.LinkAttrs{
						Index: 1,
						Name:  "lo",
						MTU:   65536,
					},
				}, nil
			},
		}
		SetNetlinkOps(mock)

		info, err := m.GetLink("lo")
		require.NoError(t, err)
		require.NotNil(t, info)
		assert.Equal(t, "lo", info.Name)
	})
}

// TestErrorHelpers_SystemErrors tests error helpers with actual syscall errors
func TestErrorHelpers_SystemErrors(t *testing.T) {
	t.Run("isNotFoundError with syscall errors", func(t *testing.T) {
		assert.True(t, isNotFoundError(syscall.ENODEV))
		assert.True(t, isNotFoundError(syscall.ENXIO))
		assert.False(t, isNotFoundError(syscall.EINVAL))
		assert.False(t, isNotFoundError(nil))
	})

	t.Run("isPermissionError with syscall errors", func(t *testing.T) {
		assert.True(t, isPermissionError(syscall.EPERM))
		assert.True(t, isPermissionError(syscall.EACCES))
		assert.False(t, isPermissionError(syscall.EINVAL))
		assert.False(t, isPermissionError(nil))
	})

	t.Run("isExistsError with syscall errors", func(t *testing.T) {
		assert.True(t, isExistsError(syscall.EEXIST))
		assert.False(t, isExistsError(syscall.EINVAL))
		assert.False(t, isExistsError(nil))
	})
}

// TestListLinks_CompleteCoverage tests ListLinks using mocks
func TestListLinks_CompleteCoverage(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkListFn: func() ([]vnl.Link, error) {
			return []vnl.Link{
				&vnl.Dummy{
					LinkAttrs: vnl.LinkAttrs{
						Index: 1,
						Name:  "lo",
						MTU:   65536,
					},
				},
				&vnl.Dummy{
					LinkAttrs: vnl.LinkAttrs{
						Index: 2,
						Name:  "eth0",
						MTU:   1500,
					},
				},
			}, nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	links, err := m.ListLinks()
	require.NoError(t, err)
	require.NotNil(t, links)
	assert.Equal(t, 2, len(links))

	// Verify all links have required fields
	for _, link := range links {
		assert.Greater(t, link.Index, 0)
		assert.NotEmpty(t, link.Name)
		assert.NotEmpty(t, link.Type)
	}
}

// TestNewManager_Concurrent tests concurrent manager access using mocks
func TestNewManager_Concurrent(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return &vnl.Dummy{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
					MTU:   65536,
				},
			}, nil
		},
		linkListFn: func() ([]vnl.Link, error) {
			return []vnl.Link{
				&vnl.Dummy{LinkAttrs: vnl.LinkAttrs{Name: "lo"}},
			}, nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	done := make(chan bool, 10)

	for i := 0; i < 10; i++ {
		go func() {
			defer func() { done <- true }()

			for j := 0; j < 50; j++ {
				_, _ = m.ListLinks()
				_, _ = m.GetLink("lo")
				_, _ = m.ListTAPs()
			}
		}()
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

// TestListLinks_SuccessWithMock tests ListLinks success path with mocks
func TestListLinks_SuccessWithMock(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkListFn: func() ([]vnl.Link, error) {
			return []vnl.Link{
				createDummyLink("lo"),
				createDummyLink("eth0"),
			}, nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	links, err := m.ListLinks()
	require.NoError(t, err)
	require.NotNil(t, links)
	assert.Len(t, links, 2)
}

// TestGetLink_GenericError tests GetLink generic error path
func TestGetLink_GenericError(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("Link not found")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	_, err := m.GetLink("nonexist-link-xyz")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

// TestOperStateConversion tests OperState conversion
func TestOperStateConversion(t *testing.T) {
	states := []vnl.LinkOperState{
		vnl.OperUp,
		vnl.OperDown,
		vnl.OperUnknown,
		vnl.OperNotPresent,
		vnl.OperLowerLayerDown,
		vnl.OperTesting,
		vnl.OperDormant,
	}

	for _, state := range states {
		dummy := &vnl.Dummy{
			LinkAttrs: vnl.LinkAttrs{
				Index:     1,
				Name:      "test",
				OperState: state,
			},
		}
		info := linkToInfo(dummy)
		// Just ensure no panic and a valid state is returned
		assert.NotEmpty(t, string(info.OperState))
	}
}

// TestLinkWithHardwareAddr tests hardware address handling
func TestLinkWithHardwareAddr(t *testing.T) {
	// Test with valid hardware address
	dummy := &vnl.Dummy{
		LinkAttrs: vnl.LinkAttrs{
			Index:        1,
			Name:         "eth0",
			HardwareAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		},
	}
	info := linkToInfo(dummy)
	assert.Equal(t, "aa:bb:cc:dd:ee:ff", info.HardwareAddr)

	// Test with nil hardware address
	dummy.HardwareAddr = nil
	info = linkToInfo(dummy)
	assert.Equal(t, "", info.HardwareAddr)

	// Test with empty hardware address
	dummy.HardwareAddr = net.HardwareAddr{}
	info = linkToInfo(dummy)
	assert.Equal(t, "", info.HardwareAddr)
}

// TestMutexProtection verifies that Manager operations are thread-safe
func TestMutexProtection(t *testing.T) {
	m := NewManager()

	// Verify concurrent access doesn't panic
	// This exercises the mutex lock/unlock paths
	done := make(chan bool, 10)

	for i := 0; i < 10; i++ {
		go func() {
			defer func() { done <- true }()
			// These operations acquire locks
			_, _ = m.GetLink("lo")
			_, _ = m.ListLinks()
			_, _ = m.GetTAP("tap-nonexist-concurrent")
			_, _ = m.ListTAPs()
		}()
	}

	// Wait for completion
	for i := 0; i < 10; i++ {
		<-done
	}

	t.Log("Concurrent operations completed without deadlock or panic")
}
