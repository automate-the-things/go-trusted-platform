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
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

const (
	entityTypeTopology = "SDNTopology"

	// topologyReads is how many records ListByHost reads at a time.
	topologyReads = 16
)

// TopologyDAO stores one record for each host: the host's part of the
// network, as the host itself last read it.
type TopologyDAO struct {
	storage        quicbaas.Storage
	logger         *logging.Logger
	requestTimeout time.Duration
}

// NewTopologyDAO creates a new TopologyDAO instance.
func NewTopologyDAO(storage quicbaas.Storage, logger *logging.Logger) *TopologyDAO {
	return &TopologyDAO{storage: storage, logger: logger, requestTimeout: defaultRequestTimeout}
}

// Put stores host as the record of the host host.ID, in place of the one
// before it. Each host writes its own record only, so there is no version to
// compare.
func (d *TopologyDAO) Put(ctx context.Context, host topology.Host) error {
	if host.ID == "" {
		return ErrInvalidHostID{Reason: "host ID is required"}
	}
	data, err := json.Marshal(host)
	if err != nil {
		return ErrSerializationFailed{EntityType: entityTypeTopology, Cause: err}
	}

	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()
	if err := d.storage.Put(ctx, entityTypeTopology, hashString(host.ID), data, 0); err != nil {
		return ErrOperationFailed{Operation: "put_topology", Cause: err}
	}
	d.logger.Debug("Topology record stored", "host", host.ID, "bytes", len(data))
	return nil
}

// ListByHost returns the records of the hosts hostIDs, in that order. A host
// with no record is left out. The records are read by their keys, not with
// the storage's List: the pinned backend can ignore a page token, and a loop
// over its pages would then not end. One failed read fails the whole, so the
// result is never a part that looks like all of it.
func (d *TopologyDAO) ListByHost(ctx context.Context, hostIDs []string) ([]topology.Host, error) {
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	records := make([]*topology.Host, len(hostIDs))
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(topologyReads)
	for i, id := range hostIDs {
		group.Go(func() error {
			record, err := d.get(ctx, id)
			records[i] = record
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}

	hosts := make([]topology.Host, 0, len(records))
	for _, record := range records {
		if record != nil {
			hosts = append(hosts, *record)
		}
	}
	return hosts, nil
}

// get reads the record of one host; it is nil when the host has none.
func (d *TopologyDAO) get(ctx context.Context, hostID string) (*topology.Host, error) {
	if hostID == "" {
		return nil, ErrInvalidHostID{Reason: "host ID is required"}
	}
	data, found, err := d.storage.Get(ctx, entityTypeTopology, hashString(hostID), 0)
	if err != nil {
		return nil, ErrOperationFailed{Operation: "get_topology", Cause: err}
	}
	if !found {
		return nil, nil
	}
	var host topology.Host
	if err := json.Unmarshal(data, &host); err != nil {
		return nil, ErrDeserializationFailed{EntityType: entityTypeTopology, Cause: err}
	}
	if err := checkNaturalKey(entityTypeTopology, hostID, host.ID); err != nil {
		return nil, err
	}
	return &host, nil
}
