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
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netlink"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

// keepOtherConfig makes the mocked switch keep its other_config, which holds
// one key of somebody else.
func keepOtherConfig(mockClient *ConfigurableMockOVSClient) map[string]string {
	config := map[string]string{"hw-offload": "true"}
	mockClient.setOVSOtherConfigFunc = func(_ context.Context, set map[string]string) error {
		maps.Copy(config, set)
		return nil
	}
	mockClient.getOVSOtherConfigFunc = func(context.Context) (map[string]string, error) { return maps.Clone(config), nil }
	mockClient.deleteOVSOtherConfigFunc = func(_ context.Context, keys []string) error {
		for _, key := range keys {
			delete(config, key)
		}
		return nil
	}
	return config
}

// TestDeletePort_FinishesTheTAPCleanupOfAnEarlierProcess pins that a device
// that outlived its port is recorded on the switch, so a new process finishes
// the delete, for this device only.
func TestDeletePort_FinishesTheTAPCleanupOfAnEarlierProcess(t *testing.T) {
	const key = tapCleanupKeyPrefix + "tap0"
	for name, tc := range map[string]struct {
		retry        string
		deleteAnswer error
		bridgeGone   bool
		newIndex     int
		rebooted     bool
	}{
		"by name":                            {retry: "tap0"},
		"by UUID":                            {retry: "uuid-tap0"},
		"bridge gone":                        {retry: "tap0", bridgeGone: true},
		"switch did not answer in time":      {retry: "tap0", deleteAnswer: ovs.ErrConnectionClosed},
		"device replaced":                    {retry: "tap0", newIndex: 8},
		"device of the index after a reboot": {retry: "tap0", rebooted: true},
	} {
		t.Run(name, func(t *testing.T) {
			earlier, mockClient := deletePortFixture()
			mockClient.OnListBridges(func(context.Context) ([]*ovs.Bridge, error) {
				return []*ovs.Bridge{{UUID: "uuid-br0", Name: "br0"}}, nil
			})
			tapSwitch(mockClient, tapPort(), tc.deleteAnswer)
			config := keepOtherConfig(mockClient)
			taps, free := fakeTAPs{"tap0": 7}, false
			earlier.netlinkManager = busyTAPs{taps, &free}
			require.Error(t, deletePort(earlier, "tap0"))
			require.Contains(t, config, key)

			svc := newTestSDNService(mockClient)
			svc.netlinkManager = busyTAPs{taps, &free}
			if tc.bridgeGone {
				mockClient.OnListBridges(func(context.Context) ([]*ovs.Bridge, error) { return nil, nil })
			}
			want := fakeTAPs{}
			switch {
			case tc.newIndex != 0:
				taps["tap0"], want["tap0"] = tc.newIndex, tc.newIndex
			case tc.rebooted:
				config[key] = strings.Replace(config[key], kernelBootID(), "an-earlier-boot", 1)
				want["tap0"] = 7
			default:
				require.Equal(t, codes.Internal, status.Code(deletePort(svc, tc.retry)))
				require.Contains(t, config, key)
			}
			require.Equal(t, codes.NotFound, status.Code(deletePort(svc, "tap1")))
			free = true

			require.NoError(t, deletePort(svc, tc.retry))
			assert.Equal(t, want, taps)
			assert.Equal(t, map[string]string{"hw-offload": "true"}, config)
			assert.Equal(t, 1, mockClient.GetCallCount("DeletePortByUUID"))
			assert.Equal(t, codes.NotFound, status.Code(deletePort(svc, tc.retry)))
		})
	}
}

// TestDeletePort_NoPortGoesWithoutItsRecord pins that the record is on the
// switch before the port is detached: a port whose device cannot be recorded
// stays, and one that has no device of this platform needs no record.
func TestDeletePort_NoPortGoesWithoutItsRecord(t *testing.T) {
	svc, mockClient := deletePortFixture(tapPort())
	taps := fakeTAPs{"tap0": 7}
	svc.netlinkManager = taps
	mockClient.setOVSOtherConfigFunc = func(context.Context, map[string]string) error { return ovs.ErrConnectionClosed }
	assert.Equal(t, codes.Unavailable, status.Code(deletePort(svc, "tap0")))
	assert.Zero(t, mockClient.GetCallCount("DeletePortByUUID"))
	assert.Contains(t, taps, "tap0")

	svc, mockClient = deletePortFixture(&ovs.Port{UUID: "uuid-port0", Name: "port0"})
	require.NoError(t, deletePort(svc, "port0"))
	assert.Zero(t, mockClient.GetCallCount("SetOVSOtherConfig"))
}

// TestDeletePort_UnreadableRecordIsNotAbsence pins what a port that is not
// there answers when the records of the switch cannot be read.
func TestDeletePort_UnreadableRecordIsNotAbsence(t *testing.T) {
	svc, mockClient := deletePortFixture()
	for answer, want := range map[error]codes.Code{
		ovs.ErrConnectionClosed: codes.Unavailable,
		ovs.ErrNoOpenVSwitchRow: codes.NotFound,
	} {
		mockClient.getOVSOtherConfigFunc = func(context.Context) (map[string]string, error) { return nil, answer }
		assert.Equal(t, want, status.Code(deletePort(svc, "tap0")), answer.Error())
	}
	mockClient.getOVSOtherConfigFunc = func(context.Context) (map[string]string, error) {
		return map[string]string{tapCleanupKeyPrefix + "tap0": "not a record"}, nil
	}
	assert.Equal(t, codes.NotFound, status.Code(deletePort(svc, "tap0")))
}

// replacedTAPs is a kernel in which another device takes the name of a new one
// before anybody looks the name up.
type replacedTAPs struct{ fakeTAPs }

func (r replacedTAPs) CreateTAPWithIndex(config *netlink.TAPConfig) (int, error) {
	index, err := r.fakeTAPs.CreateTAPWithIndex(config)
	r.fakeTAPs[config.Name] = 8
	return index, err
}

// TestAddPort_DeviceReplacedBeforeTheFirstLookUp pins that a port is recorded
// with the device that was created for it. A device that took the name since is
// deleted neither by the rollback of a failed add nor with the port.
func TestAddPort_DeviceReplacedBeforeTheFirstLookUp(t *testing.T) {
	t.Run("add fails", func(t *testing.T) {
		svc, mockClient := deletePortFixture()
		taps := fakeTAPs{}
		svc.netlinkManager = replacedTAPs{taps}
		mockClient.OnAddPort(func(context.Context, string, string) (*ovs.Port, error) { return nil, errors.New("refused") })
		mockClient.OnGetPort(func(context.Context, string) (*ovs.Port, error) { return nil, ovs.ErrPortNotFound })
		require.ErrorContains(t, addTAPPort(svc), "refused")
		assert.Equal(t, fakeTAPs{"tap0": 8}, taps)
	})
	t.Run("add succeeds", func(t *testing.T) {
		svc, mockClient := deletePortFixture()
		taps := fakeTAPs{}
		svc.netlinkManager = replacedTAPs{taps}
		require.NoError(t, addTAPPort(svc))
		added := mockClient.GetCalls("AddPortWithType")
		require.Len(t, added, 1)
		ids := map[string]string{tapIfindexKey: "7"}
		require.Equal(t, []interface{}{"br0", "tap0", "", ids}, added[0].Args)

		tapSwitch(mockClient, &ovs.Port{UUID: "uuid-tap0", Name: "tap0", ExternalIDs: ids}, nil)
		require.NoError(t, deletePort(svc, "tap0"))
		assert.Equal(t, fakeTAPs{"tap0": 8}, taps)
	})
}
