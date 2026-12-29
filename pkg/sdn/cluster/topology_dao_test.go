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

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func newTopologyTestDAO(t *testing.T) (*TopologyDAO, *quicbaas.MockStorage) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	return NewTopologyDAO(storage, logging.DefaultLogger()), storage
}

func topologyRecord(id string, bridges ...topology.Bridge) topology.Host {
	return topology.Host{
		ID: id, Name: "host-" + id, State: topology.HostAnswering,
		ReadAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Bridges: bridges,
	}
}

func TestTopologyDAO_ReplacesTheHostsRecord(t *testing.T) {
	ctx := context.Background()
	dao, storage := newTopologyTestDAO(t)

	first := topologyRecord("1", topology.Bridge{ID: "u-int", Name: "br-int"}, topology.Bridge{ID: "u-old", Name: "br-old"})
	require.NoError(t, dao.Put(ctx, first))

	second := topologyRecord("1", topology.Bridge{
		ID: "u-int", Name: "br-int", Counts: &topology.Counts{Ports: 1, Flows: 2},
		Ports: []topology.Port{{ID: "p1", Name: "vxlan0", Type: "vxlan", State: topology.StateUp, VLAN: 12,
			InstanceID: "vm-1", InstanceKind: "vm", TenantID: "tenant-a"}},
	})
	second.ReadAt = first.ReadAt.Add(30 * time.Second)
	second.Tunnels = []topology.Tunnel{
		{Kind: topology.LinkOverlay, Protocol: "vxlan", Bridge: "br-int", Port: "vxlan0", Segment: 100012, State: topology.StateUp,
			Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.2")},
		{Kind: topology.LinkTunnel, Protocol: "gre", Remote: netip.MustParseAddr("2001:db8::2")},
	}
	require.NoError(t, dao.Put(ctx, second))

	assert.Equal(t, 1, storage.Count(entityTypeTopology), "a host has one record")
	got, err := dao.ListByHost(ctx, []string{"1"})
	require.NoError(t, err)
	assert.Equal(t, []topology.Host{second}, got, "nothing of the first record is left")
}

func TestTopologyDAO_ListByHost(t *testing.T) {
	ctx := context.Background()
	dao, storage := newTopologyTestDAO(t)

	// More hosts than one page of the backend's List holds.
	var ids []string
	for i := range 150 {
		id := strconv.Itoa(i + 1)
		ids = append(ids, id)
		require.NoError(t, dao.Put(ctx, topologyRecord(id)))
	}
	slices.Reverse(ids)
	got, err := dao.ListByHost(ctx, append(slices.Clone(ids), "no-record"))
	require.NoError(t, err)
	require.Len(t, got, 150, "every record once, and none for a host without one")
	for i, host := range got {
		assert.Equal(t, ids[i], host.ID)
	}

	got, err = dao.ListByHost(ctx, []string{"7"})
	require.NoError(t, err)
	assert.Equal(t, []topology.Host{topologyRecord("7")}, got)

	got, err = dao.ListByHost(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	// A record that cannot be read, or is not the host's, fails the call.
	storage.SetData(entityTypeTopology, hashString("8"), []byte("{"))
	_, err = dao.ListByHost(ctx, []string{"7", "8"})
	var broken ErrDeserializationFailed
	assert.ErrorAs(t, err, &broken)

	storage.SetData(entityTypeTopology, hashString("9"), []byte(`{"id":"10"}`))
	_, err = dao.ListByHost(ctx, []string{"9"})
	var collision ErrNaturalKeyCollision
	assert.ErrorAs(t, err, &collision)

	down := errors.New("store down")
	storage.GetError = down
	_, err = dao.ListByHost(ctx, []string{"7"})
	assert.ErrorIs(t, err, down)
}

// foldingStorage answers Get as the store's client does: a route that is not
// found reads as a record that is not there.
type foldingStorage struct{ *quicbaas.MockStorage }

func (s foldingStorage) Get(ctx context.Context, entityType string, id, shardID uint64) ([]byte, bool, error) {
	data, found, err := s.MockStorage.Get(ctx, entityType, id, shardID)
	if err != nil {
		return nil, false, nil
	}
	return data, found, nil
}

func TestTopologyDAO_NoRouteIsNoMissingRecord(t *testing.T) {
	ctx := context.Background()
	_, storage := newTopologyTestDAO(t)
	dao := NewTopologyDAO(foldingStorage{storage}, logging.DefaultLogger())
	require.NoError(t, dao.Put(ctx, topologyRecord("7")))

	// A host with no record is left out.
	got, err := dao.ListByHost(ctx, []string{"7", "8"})
	require.NoError(t, err)
	assert.Equal(t, []topology.Host{topologyRecord("7")}, got)

	noRoute := errors.New("shard 1 not found")
	storage.GetError = noRoute
	got, err = dao.ListByHost(ctx, []string{"7", "8"})
	assert.ErrorIs(t, err, noRoute)
	var failed ErrOperationFailed
	assert.ErrorAs(t, err, &failed)
	assert.Empty(t, got)
}

func TestTopologyDAO_Refuses(t *testing.T) {
	ctx := context.Background()
	dao, storage := newTopologyTestDAO(t)
	var invalid ErrInvalidHostID
	assert.ErrorAs(t, dao.Put(ctx, topology.Host{}), &invalid)
	_, err := dao.ListByHost(ctx, []string{""})
	assert.ErrorAs(t, err, &invalid)
	assert.Equal(t, "invalid host ID : host ID is required", err.Error())

	down := errors.New("store down")
	storage.PutError = down
	assert.ErrorIs(t, dao.Put(ctx, topologyRecord("1")), down)
}

// The figures of docs/sdn/architecture.md, "The topology of every host": a
// host with 4096 ports on 16 bridges and 1024 tunnels stays far below the
// 4 MiB a gRPC server takes in one message by default, the lowest limit on
// the way to the store.
func TestTopologyDAO_SizeOfALargeHostsRecord(t *testing.T) {
	const bridges, portsPerBridge, tunnels, limit = 16, 256, 1024, 4 << 20
	host := topologyRecord("18446744073709551615")
	for b := range bridges {
		bridge := topology.Bridge{ID: "00000000-0000-4000-8000-000000000000", Name: fmt.Sprintf("br-%012d", b),
			Counts: &topology.Counts{Ports: portsPerBridge, Flows: 100000}}
		for p := range portsPerBridge {
			bridge.Ports = append(bridge.Ports, topology.Port{
				ID: "00000000-0000-4000-8000-000000000000", Name: fmt.Sprintf("tap%012d", p), Type: "system",
				State: topology.StateDown, VLAN: 4094, InstanceID: "00000000-0000-4000-8000-000000000000",
				InstanceKind: "container", TenantID: "00000000-0000-4000-8000-000000000000",
			})
		}
		host.Bridges = append(host.Bridges, bridge)
	}
	for range tunnels {
		host.Tunnels = append(host.Tunnels, topology.Tunnel{
			Kind: topology.LinkOverlay, Protocol: "vxlan", Bridge: "br-000000000000", Port: "vxlan0", Segment: 16777215,
			State: topology.StateDown, Local: netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:6666"),
			Remote: netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:7777"),
		})
	}
	data, err := json.Marshal(host)
	require.NoError(t, err)
	t.Logf("%d ports, %d tunnels: %d bytes", bridges*portsPerBridge, tunnels, len(data))
	assert.Less(t, len(data), limit/2)
}
