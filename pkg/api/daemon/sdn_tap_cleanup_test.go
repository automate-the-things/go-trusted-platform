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

package daemon

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAddPort_RollbackLeavesTheDeviceOfAnotherPort pins that a failed add does
// not delete a device while a port of that name exists, whoever owns the port,
// and that the device stays recorded until the port is gone.
func TestAddPort_RollbackLeavesTheDeviceOfAnotherPort(t *testing.T) {
	svc, mockClient := deletePortFixture()
	taps := fakeTAPs{}
	svc.netlinkManager = taps
	mockClient.OnAddPort(func(context.Context, string, string) (*ovs.Port, error) { return nil, ovs.ErrPortExists })
	other := &ovs.Port{UUID: "uuid-other", Name: "tap0", ExternalIDs: map[string]string{tapIfindexKey: "3"}}
	mockClient.OnGetPort(func(context.Context, string) (*ovs.Port, error) { return other, nil })

	require.ErrorContains(t, addTAPPort(svc), ovs.ErrPortExists.Error())
	assert.Equal(t, fakeTAPs{"tap0": 7}, taps)
	assert.Contains(t, svc.tapCleanups, "tap0")
	assert.Zero(t, mockClient.GetCallCount("DeletePortByUUID"))

	// The other port is gone: the next delete finishes the rollback.
	mockClient.OnGetPort(func(context.Context, string) (*ovs.Port, error) { return nil, ovs.ErrPortNotFound })
	require.NoError(t, deletePort(svc, "tap0"))
	assert.Empty(t, taps)
	assert.Empty(t, svc.tapCleanups)
}
