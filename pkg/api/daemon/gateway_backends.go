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
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
)

// gatewayChildProbeTimeout bounds the start-up probe of the datapath
// child's services, so an unresponsive child cannot hold platformd's start.
const gatewayChildProbeTimeout = 3 * time.Second

// gatewayChildServices records which live services the datapath child
// hosts. A child with the NAT64 section off, or without an OVS perf
// backend, answers those calls ErrServiceNotActive, so its routes would
// only ever return 503 (#2703 Codex P1).
type gatewayChildServices struct {
	lb, nat64, perf bool
}

// probeGatewayChild asks the datapath child which of the load balancer,
// NAT64 and perf services it hosts. When the child does not answer its
// Status call (gatewayd may start after platformd) nothing is known and
// every service is taken as hosted, so the calls answer from the child
// once it is up.
func probeGatewayChild(client *ipc.Client) gatewayChildServices {
	ctx, cancel := context.WithTimeout(context.Background(), gatewayChildProbeTimeout)
	defer cancel()
	if _, err := client.Status(ctx); err != nil {
		return gatewayChildServices{lb: true, nat64: true, perf: true}
	}
	hosted := func(err error) bool {
		var notActive *gateway.ErrServiceNotActive
		return !errors.As(err, &notActive)
	}
	_, lbErr := client.LBStatus(ctx)
	_, nat64Err := client.NAT64Status(ctx)
	_, perfErr := client.Conntrack(ctx, 0)
	return gatewayChildServices{lb: hosted(lbErr), nat64: hosted(nat64Err), perf: hosted(perfErr)}
}

// gatewayBackendOptions picks the gateway service's load-balancer, NAT64 and
// perf backends (#660). With a datapath socket configured, all three are the
// gatewayd datapath child, reached over live IPC on the #557 supervisor seam:
// every API read and control action goes to the process that owns the
// state, and a child that is not running reports unavailable. The IPC perf
// replaces localPerf. Without a socket only localPerf (OVS on this host, may
// be nil) is wired, and the load-balancer and NAT64 verbs stay unavailable.
//
// The returned client is nil when no socket is configured; the caller owns
// it and closes it on shutdown.
func gatewayBackendOptions(datapathSocket string, localPerf GatewayPerfInterface) ([]GatewayServiceOption, *ipc.Client, error) {
	if datapathSocket == "" {
		if localPerf == nil {
			return nil, nil, nil
		}
		return []GatewayServiceOption{WithPerf(localPerf)}, nil, nil
	}
	client, err := ipc.Dial(datapathSocket)
	if err != nil {
		return nil, nil, err
	}
	// Wire only the services the child hosts, so the capabilities listing
	// and the routes report SERVICE_NOT_CONFIGURED for the rest (#2703
	// Codex P1). A child without perf leaves platformd's local perf.
	hosted := probeGatewayChild(client)
	var opts []GatewayServiceOption
	if hosted.lb {
		opts = append(opts, WithLoadBalancer(client))
	}
	if hosted.nat64 {
		opts = append(opts, WithNAT64(client))
	}
	if hosted.perf {
		opts = append(opts, WithPerf(client))
	} else if localPerf != nil {
		opts = append(opts, WithPerf(localPerf))
	}
	return opts, client, nil
}

// closeGatewayIPC releases the gatewayd IPC client on shutdown. It is a
// no-op when no datapath socket is configured.
func (d *Daemon) closeGatewayIPC() {
	if d.gatewayIPC == nil {
		return
	}
	if err := d.gatewayIPC.Close(); err != nil {
		d.logger.Warn("Gateway IPC client close failed", "error", err)
	}
}
