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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	vnl "github.com/vishvananda/netlink"
)

// TestSetLinkMTU_AllErrorConditions tests all error paths in SetLinkMTU
func TestSetLinkMTU_AllErrorConditions(t *testing.T) {
	m := NewManager()

	tests := []struct {
		name    string
		ifName  string
		mtu     int
		errType ErrorType
	}{
		{
			name:    "empty interface name",
			ifName:  "",
			mtu:     1500,
			errType: ErrorTypeInvalidName,
		},
		{
			name:    "MTU too small",
			ifName:  "lo",
			mtu:     67,
			errType: ErrorTypeSetupFailed,
		},
		{
			name:    "MTU too large",
			ifName:  "lo",
			mtu:     65537,
			errType: ErrorTypeSetupFailed,
		},
		{
			name:    "negative MTU",
			ifName:  "lo",
			mtu:     -100,
			errType: ErrorTypeSetupFailed,
		},
		{
			name:    "nonexistent interface with valid MTU",
			ifName:  "nonexist-if-mtu-789",
			mtu:     1500,
			errType: ErrorTypeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.SetLinkMTU(tt.ifName, tt.mtu)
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

// TestSetLinkMTU_AllPaths tests all paths in SetLinkMTU using mocks
func TestSetLinkMTU_AllPaths(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()
	tapName := "tap-setup3"
	var currentMTU = 1500

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
					MTU:   currentMTU,
				},
				Mode:  vnl.TUNTAP_MODE_TAP,
				Owner: 1000,
				Group: 1000,
			}, nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			currentMTU = mtu
			return nil
		},
	}
	SetNetlinkOps(mock)

	// Test setting various MTU values
	for _, mtu := range []int{576, 1280, 1500, 9000} {
		err := m.SetLinkMTU(tapName, mtu)
		require.NoError(t, err)

		info, err := m.GetLink(tapName)
		require.NoError(t, err)
		assert.Equal(t, mtu, info.MTU)
	}
}

// TestSetLinkMTU_GenericErrorPath tests generic error path in SetLinkMTU
func TestSetLinkMTU_GenericErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			return errors.New("generic error")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.SetLinkMTU("tap-mtu-err", 1400)
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeSetupFailed, netlinkErr.Type)
}

// TestSetLinkMTU_MultipleSuccess tests multiple MTU changes
func TestSetLinkMTU_MultipleSuccess(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkSetMTUFn: func(link vnl.Link, mtu int) error {
			return nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	// Set multiple MTU values
	err := m.SetLinkMTU("tap-test", 1400)
	require.NoError(t, err)

	err = m.SetLinkMTU("tap-test", 1500)
	require.NoError(t, err)
}

// TestSetLinkMTU_InvalidValues tests invalid MTU values
func TestSetLinkMTU_InvalidValues(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	// Test invalid MTU - too small
	err := m.SetLinkMTU("tap-test", 1)
	require.Error(t, err)

	// Test invalid MTU - too large
	err = m.SetLinkMTU("tap-test", 999999)
	require.Error(t, err)

	// Test invalid MTU - negative (will be caught as too small)
	err = m.SetLinkMTU("tap-test", -1)
	require.Error(t, err)
}
