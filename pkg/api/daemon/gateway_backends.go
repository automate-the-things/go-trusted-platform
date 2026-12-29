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
	"errors"
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/ipc"
)

// routingSocketName is the control socket of gatewayd's routing process,
// which its supervisor puts beside the datapath process's.
const routingSocketName = "routing.sock"

// gatewayIPCClients are platformd's live IPC clients to gatewayd.
type gatewayIPCClients struct {
	datapath   *ipc.Client
	routing    *ipc.Client
	supervisor *ipc.Client
}

// Close releases the clients.
func (c *gatewayIPCClients) Close() error {
	return errors.Join(c.datapath.Close(), c.routing.Close(), c.supervisor.Close())
}

// gatewayBackendOptions picks the gateway service's load-balancer, NAT64,
// perf and BGP backends (#660). With a datapath socket configured, the first
// three are the gatewayd datapath child, reached over live IPC on the #557
// supervisor seam, and BGP is the routing child on the socket beside it, with
// the supervisor's own socket there to say whether BGP is configured. Those
// two are used only while gatewayd's supervisor owns them, the supervisor's
// only while the supervisor itself listens on it (ipc.DialSupervised), and the
// routing socket only while the routing process that the supervisor runs does:
// every API read and control action goes to the process that owns the
// state. A child that is not running reports unavailable; one that runs
// without a service (perf, with no OVS runtime) says so, and that service's
// verbs answer SERVICE_NOT_CONFIGURED. The IPC perf
// replaces localPerf. Without a socket only localPerf (OVS on this host, may
// be nil) is wired, and the load-balancer, NAT64 and BGP verbs stay
// unavailable.
//
// The returned clients are nil when no socket is configured; the caller owns
// them and closes them on shutdown.
func gatewayBackendOptions(datapathSocket string, localPerf GatewayPerfInterface) ([]GatewayServiceOption, *gatewayIPCClients, error) {
	return gatewayBackends(datapathSocket, localPerf, ipc.DialSupervised)
}

// gatewayBackends is gatewayBackendOptions with the dialer of the supervisor's
// socket, which a test that is not a supervisor replaces.
func gatewayBackends(datapathSocket string, localPerf GatewayPerfInterface, dialSupervisor func(path string) (*ipc.Client, error)) ([]GatewayServiceOption, *gatewayIPCClients, error) {
	if datapathSocket == "" {
		if localPerf == nil {
			return nil, nil, nil
		}
		return []GatewayServiceOption{WithPerf(localPerf)}, nil, nil
	}
	datapath, err := ipc.Dial(datapathSocket)
	if err != nil {
		return nil, nil, err
	}
	runtimeDir := filepath.Dir(datapathSocket)
	supervisor, err := dialSupervisor(filepath.Join(runtimeDir, ipc.SupervisorSocket))
	if err != nil {
		return nil, nil, errors.Join(err, datapath.Close())
	}
	routing, err := ipc.DialRouting(filepath.Join(runtimeDir, routingSocketName), supervisor)
	if err != nil {
		return nil, nil, errors.Join(err, supervisor.Close(), datapath.Close())
	}
	return []GatewayServiceOption{
		WithLoadBalancer(datapath),
		WithNAT64(datapath),
		WithPerf(datapath),
		WithBGP(ipc.NewRoutingClient(routing, supervisor)),
	}, &gatewayIPCClients{datapath: datapath, routing: routing, supervisor: supervisor}, nil
}

// closeGatewayIPC releases the gatewayd IPC clients on shutdown. It is a
// no-op when no datapath socket is configured.
func (d *Daemon) closeGatewayIPC() {
	if d.gatewayIPC == nil {
		return
	}
	if err := d.gatewayIPC.Close(); err != nil {
		d.logger.Warn("Gateway IPC client close failed", "error", err)
	}
}
