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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestSetLinkUp_ErrorConditions tests all error conditions in SetLinkUp
func TestSetLinkUp_ErrorConditions(t *testing.T) {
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
			ifName:  "nonexist-if-xyz-123",
			errType: ErrorTypeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.SetLinkUp(tt.ifName)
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

// TestSetLinkDown_ErrorConditions tests all error conditions in SetLinkDown
func TestSetLinkDown_ErrorConditions(t *testing.T) {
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
			ifName:  "nonexist-if-xyz-456",
			errType: ErrorTypeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.SetLinkDown(tt.ifName)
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

// TestSetLinkUp_AllPaths tests all paths in SetLinkUp using mocks
func TestSetLinkUp_AllPaths(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()
	tapName := "tap-setup1"
	var linkUp bool

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			flags := net.Flags(0)
			if linkUp {
				flags = net.FlagUp
			}
			return &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
					MTU:   1500,
					Flags: flags,
				},
				Mode:  vnl.TUNTAP_MODE_TAP,
				Owner: 1000,
				Group: 1000,
			}, nil
		},
		linkSetUpFn: func(link vnl.Link) error {
			linkUp = true
			return nil
		},
		linkSetDownFn: func(link vnl.Link) error {
			linkUp = false
			return nil
		},
	}
	SetNetlinkOps(mock)

	// Bring it down first
	err := m.SetLinkDown(tapName)
	require.NoError(t, err)

	// Now test SetLinkUp
	err = m.SetLinkUp(tapName)
	require.NoError(t, err)

	// Verify it's up
	info, err := m.GetLink(tapName)
	require.NoError(t, err)
	assert.True(t, IsUp(info.Flags))

	// Test idempotent - set up when already up
	err = m.SetLinkUp(tapName)
	require.NoError(t, err)
}

// TestSetLinkDown_AllPaths tests all paths in SetLinkDown using mocks
func TestSetLinkDown_AllPaths(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()
	tapName := "tap-setup2"
	var linkUp = true

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			flags := net.Flags(0)
			if linkUp {
				flags = net.FlagUp
			}
			return &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
					MTU:   1500,
					Flags: flags,
				},
				Mode:  vnl.TUNTAP_MODE_TAP,
				Owner: 1000,
				Group: 1000,
			}, nil
		},
		linkSetUpFn: func(link vnl.Link) error {
			linkUp = true
			return nil
		},
		linkSetDownFn: func(link vnl.Link) error {
			linkUp = false
			return nil
		},
	}
	SetNetlinkOps(mock)

	// Bring it up first
	err := m.SetLinkUp(tapName)
	require.NoError(t, err)

	// Now test SetLinkDown
	err = m.SetLinkDown(tapName)
	require.NoError(t, err)

	// Verify it's down
	info, err := m.GetLink(tapName)
	require.NoError(t, err)
	assert.False(t, IsUp(info.Flags))

	// Test idempotent - set down when already down
	err = m.SetLinkDown(tapName)
	require.NoError(t, err)
}

// TestSetLinkUp_GenericErrorPath tests generic error path in SetLinkUp
func TestSetLinkUp_GenericErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetUpFn: func(link vnl.Link) error {
			return errors.New("generic error")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkUp("tap-up-err")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeStateFailed, netlinkErr.Type)
}

// TestSetLinkUp_IdempotentSuccess tests that SetLinkUp is idempotent
func TestSetLinkUp_IdempotentSuccess(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetUpFn: func(link vnl.Link) error {
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	// Bring it up twice (should succeed - idempotent)
	err := m.SetLinkUp("tap-test")
	require.NoError(t, err)

	err = m.SetLinkUp("tap-test")
	require.NoError(t, err)
}

// TestSetLinkDown_GenericErrorPath tests generic error path in SetLinkDown
func TestSetLinkDown_GenericErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetDownFn: func(link vnl.Link) error {
			return errors.New("generic error")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkDown("tap-down-err")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeStateFailed, netlinkErr.Type)
}

// TestSetLinkDown_IdempotentSuccess tests that SetLinkDown is idempotent
func TestSetLinkDown_IdempotentSuccess(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetDownFn: func(link vnl.Link) error {
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	// Bring it down twice (should succeed - idempotent)
	err := m.SetLinkDown("tap-test")
	require.NoError(t, err)

	err = m.SetLinkDown("tap-test")
	require.NoError(t, err)
}
