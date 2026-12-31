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
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestCreateTAP_ErrorPaths tests error paths in CreateTAP
func TestCreateTAP_ErrorPaths(t *testing.T) {
	defer ResetNetlinkOps()

	t.Run("MTU set failure triggers cleanup", func(t *testing.T) {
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
			Name:    "tap-clean",
			Owner:   1000,
			Group:   1000,
			MTU:     999999, // Invalid MTU
			Persist: true,
		}

		err := m.CreateTAP(config)
		require.Error(t, err)

		var netlinkErr *NetlinkError
		require.ErrorAs(t, err, &netlinkErr)
		assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
	})

	t.Run("permission error on create", func(t *testing.T) {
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
			Name:  "tap-perm-test",
			Owner: 1000,
			Group: 1000,
		}

		err := m.CreateTAP(config)
		require.Error(t, err)

		var netlinkErr *NetlinkError
		require.ErrorAs(t, err, &netlinkErr)
		assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
	})

	t.Run("exists error on create", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkByNameFn: func(name string) (vnl.Link, error) {
				return createTuntapLink(name, vnl.TUNTAP_MODE_TAP), nil
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()

		config := &TAPConfig{
			Name:  "tap-exists-test",
			Owner: 1000,
			Group: 1000,
		}

		err := m.CreateTAP(config)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "already exists")
	})
}

// TestGetTAP_NotTAPDevice_Coverage tests that GetTAP refuses a link that is not a TAP device
func TestGetTAP_NotTAPDevice_Coverage(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	_, err := m.GetTAP("lo")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a TAP device")
}

// TestGetTAP_ErrorPaths tests various error paths in GetTAP
func TestGetTAP_ErrorPaths(t *testing.T) {
	defer ResetNetlinkOps()

	t.Run("empty name", func(t *testing.T) {
		m := NewManager()
		_, err := m.GetTAP("")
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

		m := NewManager()
		_, err := m.GetTAP("tap-nonexistent-xyz")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("not a TAP device", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkByNameFn: func(name string) (vnl.Link, error) {
				return createDummyLink(name), nil
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()
		_, err := m.GetTAP("lo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a TAP device")
	})
}

// TestListTAPs_ErrorPath tests error path in ListTAPs
func TestListTAPs_ErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	t.Run("success", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkListFn: func() ([]vnl.Link, error) {
				return []vnl.Link{
					createDummyLink("lo"),
					createTuntapLink("tap0", vnl.TUNTAP_MODE_TAP),
				}, nil
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()
		taps, err := m.ListTAPs()
		require.NoError(t, err)
		require.NotNil(t, taps)
		assert.Len(t, taps, 1)
	})

	t.Run("list error", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkListFn: func() ([]vnl.Link, error) {
				return nil, errors.New("list failed")
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()
		_, err := m.ListTAPs()
		require.Error(t, err)

		var netlinkErr *NetlinkError
		require.ErrorAs(t, err, &netlinkErr)
		assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
	})
}

// TestGetTAP_TUNDevice tests GetTAP with TUN device
func TestGetTAP_TUNDevice(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createTuntapLink(name, vnl.TUNTAP_MODE_TUN), nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	_, err := m.GetTAP("tun-test-tap")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TUN")
}

// TestDeleteLinkUnsafe_Coverage tests deleteLinkUnsafe, called directly and as the cleanup after a failed MTU change
func TestDeleteLinkUnsafe_Coverage(t *testing.T) {
	defer ResetNetlinkOps()

	t.Run("cleanup after MTU failure", func(t *testing.T) {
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
				return syscall.EINVAL
			},
			linkDelFn: func(link vnl.Link) error {
				return nil
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()

		config := &TAPConfig{
			Name:    "tap-unsafe",
			Owner:   1000,
			Group:   1000,
			MTU:     999999,
			Persist: true,
		}

		err := m.CreateTAP(config)
		require.Error(t, err)
	})

	t.Run("direct delete success", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkByNameFn: func(name string) (vnl.Link, error) {
				return createDummyLink(name), nil
			},
			linkDelFn: func(link vnl.Link) error {
				return nil
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()
		err := m.deleteLinkUnsafe("test0")
		require.NoError(t, err)
	})
}
