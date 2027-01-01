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

// TestDeleteLink_AllErrorConditions tests all error paths in DeleteLink
func TestDeleteLink_AllErrorConditions(t *testing.T) {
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
			ifName:  "nonexist-del-if-321",
			errType: ErrorTypeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := m.DeleteLink(tt.ifName)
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

// TestDeleteLink_SuccessPath tests successful DeleteLink
func TestDeleteLink_SuccessPath(t *testing.T) {
	m := NewManager()

	if os.Geteuid() != 0 {
		// Non-root: test error paths only
		err := m.DeleteLink("nonexistent-xyz")
		if err == nil {
			t.Error("expected error for nonexistent interface")
		}
		return
	}

	// Root: test full lifecycle
	tapName := "tap-del-success"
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

	// Delete successfully
	err := m.DeleteLink(tapName)
	if err != nil {
		t.Errorf("DeleteLink failed: %v", err)
	}

	// Verify deleted
	_, err = m.GetLink(tapName)
	verifyErrorType(t, err, ErrorTypeNotFound)
}

// TestDeleteLink_AllPaths tests all paths in DeleteLink using mocks
func TestDeleteLink_AllPaths(t *testing.T) {
	defer ResetNetlinkOps()

	m := NewManager()
	tapName := "tap-setup4"
	var exists = true

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			if !exists {
				return nil, errors.New("Link not found")
			}
			return &vnl.Tuntap{
				LinkAttrs: vnl.LinkAttrs{
					Index: 1,
					Name:  name,
					MTU:   1500,
				},
				Mode:  vnl.TUNTAP_MODE_TAP,
				Owner: 1000,
				Group: 1000,
			}, nil
		},
		linkDelFn: func(link vnl.Link) error {
			exists = false
			return nil
		},
	}
	SetNetlinkOps(mock)

	// Delete the link
	err := m.DeleteLink(tapName)
	require.NoError(t, err)

	// Verify it's gone
	_, err = m.GetLink(tapName)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

// TestDeleteLink_GenericErrorPath tests generic error path in DeleteLink
func TestDeleteLink_GenericErrorPath(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return createDummyLink(name), nil
		},
		linkDelFn: func(link vnl.Link) error {
			return errors.New("generic error")
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.DeleteLink("tap-del-err")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeDeleteFailed, netlinkErr.Type)
}

// TestDeleteLink_SuccessPath tests successful delete
func TestDeleteLink_MockedSuccessPath(t *testing.T) {
	defer ResetNetlinkOps()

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

	err := m.DeleteLink("tap-del")
	require.NoError(t, err)
}

// TestDeleteLinkLookupError tests delete when lookup fails
func TestDeleteLinkLookupError(t *testing.T) {
	defer ResetNetlinkOps()

	mock := &mockNetlinkOps{
		linkByNameFn: func(name string) (vnl.Link, error) {
			return nil, syscall.ENODEV
		},
	}
	SetNetlinkOps(mock)

	m := NewManager()

	err := m.DeleteLink("nonexistent")
	require.Error(t, err)

	var netlinkErr *NetlinkError
	require.ErrorAs(t, err, &netlinkErr)
	assert.Equal(t, ErrorTypeNotFound, netlinkErr.Type)
}
