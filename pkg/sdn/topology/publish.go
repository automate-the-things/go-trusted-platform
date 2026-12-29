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

package topology

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	// publishInterval is how old a host's record gets before the host writes
	// it again with no change of its switch.
	publishInterval = 30 * time.Second
	// checkInterval is how often a host reads its switch for a change.
	checkInterval = 5 * time.Second
	// staleAfter is the age above which a record's host does not answer:
	// three missed writes.
	staleAfter = 3 * publishInterval
)

// RecordStore keeps one record for each host.
type RecordStore interface {
	// Put replaces the record of the host host.ID.
	Put(ctx context.Context, host Host) error
}

// ReadFunc reads this host's part of the network. It reports false when the
// host has no record to keep, as one in no cluster.
type ReadFunc func(ctx context.Context) (Host, bool, error)

// Publisher keeps this host's record: it writes it when the host's bridges,
// ports or tunnels change, and every 30 seconds with the counts.
type Publisher struct {
	read   ReadFunc
	store  RecordStore
	logger *logging.Logger

	// last is the record last written, nil before the first.
	last *Host
	// failing is set while the last try failed, so an outage is one warning.
	failing bool
}

// NewPublisher returns a publisher of what read gives to store.
func NewPublisher(read ReadFunc, store RecordStore, logger *logging.Logger) *Publisher {
	return &Publisher{read: read, store: store, logger: logger}
}

// Run publishes until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	p.run(ctx, ticker.C)
}

func (p *Publisher) run(ctx context.Context, ticks <-chan time.Time) {
	for ctx.Err() == nil {
		p.publish(ctx)
		select {
		case <-ctx.Done():
		case <-ticks:
		}
	}
}

// publish reads the host once and writes its record when that is due. A
// failed read writes nothing, so the record ages; after a failed write the
// next call tries again.
func (p *Publisher) publish(ctx context.Context) {
	host, ok, err := p.read(ctx)
	if err != nil {
		p.failed(ctx, "Network topology of this host not read", err)
		return
	}
	if !ok || !p.due(host) {
		return
	}
	if err := p.store.Put(ctx, host); err != nil {
		p.failed(ctx, "Network topology of this host not stored", err)
		return
	}
	p.last, p.failing = &host, false
}

func (p *Publisher) failed(ctx context.Context, msg string, err error) {
	if ctx.Err() != nil {
		return // the publisher is stopping
	}
	if p.failing {
		p.logger.Debug(msg, "error", err)
		return
	}
	p.failing = true
	p.logger.Warn(msg, "error", err)
}

// due reports whether host is to be written: it is not what the last record
// has, or that record is old. Half a check is taken off the interval, so a
// check that comes a moment early does not put the write off to the next.
func (p *Publisher) due(host Host) bool {
	return p.last == nil || host.ReadAt.Sub(p.last.ReadAt) >= publishInterval-checkInterval/2 ||
		!reflect.DeepEqual(withoutCounts(host), withoutCounts(*p.last))
}

// withoutCounts is host without what changes while its network does not: the
// time it was read and the counts.
func withoutCounts(host Host) Host {
	host.ReadAt = time.Time{}
	host.Bridges = slices.Clone(host.Bridges)
	for i := range host.Bridges {
		host.Bridges[i].Counts = nil
	}
	return host
}

// Members returns the hosts of the cluster: self, which was read just now,
// and each other member with what its record has. A member whose record is
// absent from records, or more than 90 seconds from now, does not answer.
func Members(self Host, members []Identity, records []Host, now time.Time) []Host {
	hosts := []Host{self}
	for _, m := range members {
		if m.ID == self.ID {
			continue
		}
		host := Host{ID: m.ID, Name: m.Name, State: HostNotAnswering}
		if i := slices.IndexFunc(records, func(r Host) bool { return r.ID == m.ID }); i >= 0 {
			host = records[i]
			host.State = HostAnswering
			// A record from the future is of a host whose clock is wrong:
			// its age is not known, and it would outlive its host.
			if now.Sub(host.ReadAt).Abs() > staleAfter {
				host.State = HostNotAnswering
			}
		}
		hosts = append(hosts, host)
	}
	return hosts
}
