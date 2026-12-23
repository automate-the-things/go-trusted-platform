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

package gateway

import (
	"context"

	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// trafficSource is the optional part of a proxy handler that meters its
// tenants' traffic (proxysvc.Handler). ok is false without a meter.
type trafficSource interface {
	AllTrafficCounters() (startID string, all []sdkmetering.TrafficCounters, ok bool)
}

// collectTraffic reports the per-tenant traffic counters of the proxy
// service, read from its child's snapshot when the proxy is supervised. It
// returns nil, never zero counters, when there is no meter to read or the
// child is unreadable: zeros would read as a meter that started again.
func (g *Gateway) collectTraffic(ctx context.Context) *gwstate.TrafficReport {
	if g.supervisedHandler(ServiceProxy) {
		child := g.readSupervisedSnapshot(ctx, ServiceProxy)
		if child == nil {
			return nil
		}
		return child.Traffic
	}
	g.mu.RLock()
	handler := g.serviceHandlers[ServiceProxy]
	g.mu.RUnlock()
	source, ok := handler.(trafficSource)
	if !ok {
		return nil
	}
	startID, counters, ok := source.AllTrafficCounters()
	if !ok {
		return nil
	}
	return &gwstate.TrafficReport{StartID: startID, Counters: counters}
}
