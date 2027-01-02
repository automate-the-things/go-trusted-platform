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

// TestSetLinkUp_PermissionError_Mock tests permission error path using mocks
func TestSetLinkUp_PermissionError_Mock(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetUpFn: func(link vnl.Link) error {
			return syscall.EPERM
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkUp("lo")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
}

// TestSetLinkDown_PermissionError_Mock tests permission error path using mocks
func TestSetLinkDown_PermissionError_Mock(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetDownFn: func(link vnl.Link) error {
			return syscall.EACCES
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkDown("lo")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
}

// TestSetLinkMTU_PermissionError_Mock tests permission error path using mocks
func TestSetLinkMTU_PermissionError_Mock(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			return syscall.EPERM
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkMTU("lo", 1500)
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
}

// TestDeleteLink_PermissionError_Mock tests permission error path using mocks
func TestDeleteLink_PermissionError_Mock(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkDelFn: func(link vnl.Link) error {
			return syscall.EPERM
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.DeleteLink("lo")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypePermission, netlinkErr.Type)
}

// TestGetLink_ErrorPath tests the error path in GetLink
func TestGetLink_ErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, errors.New("unexpected error")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	_, err := m.GetLink("nonexistent-interface-12345")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
}

// TestListLinks_ErrorPath tests error path in ListLinks
func TestListLinks_ErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	t.Run("success", func(t *testing.T) {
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
	})

	t.Run("list error", func(t *testing.T) {
		mock := &mockNetlinkOps{
			linkListFn: func() ([]vnl.Link, error) {
				return nil, errors.New("list failed")
			},
		}
		SetNetlinkOps(mock)

		m := NewManager()
		_, err := m.ListLinks()
		require.Error(t, err)

		var netlinkErr *NetlinkError
		require.ErrorAs(t, err, &netlinkErr)
		assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
	})
}

// TestErrorHelpers_EdgeCases tests edge cases in error helper functions
func TestErrorHelpers_EdgeCases(t *testing.T) {
	t.Run("isNotFoundError with nil", func(t *testing.T) {
		assert.False(t, isNotFoundError(nil))
	})

	t.Run("isNotFoundError with ENODEV", func(t *testing.T) {
		assert.True(t, isNotFoundError(syscall.ENODEV))
	})

	t.Run("isNotFoundError with ENXIO", func(t *testing.T) {
		assert.True(t, isNotFoundError(syscall.ENXIO))
	})

	t.Run("isPermissionError with nil", func(t *testing.T) {
		assert.False(t, isPermissionError(nil))
	})

	t.Run("isPermissionError with EPERM", func(t *testing.T) {
		assert.True(t, isPermissionError(syscall.EPERM))
	})

	t.Run("isPermissionError with EACCES", func(t *testing.T) {
		assert.True(t, isPermissionError(syscall.EACCES))
	})

	t.Run("isExistsError with nil", func(t *testing.T) {
		assert.False(t, isExistsError(nil))
	})

	t.Run("isExistsError with EEXIST", func(t *testing.T) {
		assert.True(t, isExistsError(syscall.EEXIST))
	})
}
