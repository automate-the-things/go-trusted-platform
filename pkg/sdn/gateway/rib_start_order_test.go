// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package gateway_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/nat64"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/tunnel"
)

var errNoRIB = errors.New("the rib process does not run")

// processLauncher launches each process with the launcher of its name.
type processLauncher map[string]*gatewayLauncher

func (l processLauncher) Launch(ctx context.Context, spec process.Spec) (process.Child, error) {
	launcher, ok := l[spec.Definition.Name]
	if !ok {
		return nil, errors.New("unexpected process " + spec.Definition.Name)
	}
	return launcher.Launch(ctx, spec)
}

// ribTunnels is a tunnel manager that needs the rib process, as the netlink
// one does for its routes: at once here, so that a wrong order is a failure
// and not a wait.
type ribTunnels struct {
	ribRuns func() bool

	mu     sync.Mutex
	names  []string
	closed error
}

func (r *ribTunnels) EnsureTunnel(_ context.Context, cfg tunnel.TunnelConfig) error {
	if !r.ribRuns() {
		return errNoRIB
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, cfg.Name)
	return nil
}

func (r *ribTunnels) RemoveTunnel(context.Context, string) error { return nil }

func (r *ribTunnels) ListTunnels(context.Context) ([]*tunnel.TunnelStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*tunnel.TunnelStatus
	for _, name := range r.names {
		out = append(out, &tunnel.TunnelStatus{Name: name, State: tunnel.TunnelStateUp})
	}
	return out, nil
}

func (r *ribTunnels) SweepIPsec() error              { return nil }
func (r *ribTunnels) Uplinks() []tunnel.UplinkStatus { return nil }

func (r *ribTunnels) Close(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ribRuns() {
		r.closed = errNoRIB
	}
	return r.closed
}

// idleTranslator is a NAT64 driver that programs nothing.
type idleTranslator struct{}

func (idleTranslator) Apply(context.Context, nat64.Instance) (bool, error) { return true, nil }
func (idleTranslator) Remove(context.Context, string) error                { return nil }
func (idleTranslator) Stats(context.Context, string) (nat64.Stats, error) {
	return nat64.Stats{Present: true}, nil
}

// Whichever service starts the datapath process, rib runs before that process
// and until it has ended: its tunnels hand their routes to rib.
func TestSupervisedGateway_RibRunsWhileTheDatapathProcessDoes(t *testing.T) {
	services := map[string]func(*gateway.GatewayConfig){
		gateway.ServiceFirewall: func(cfg *gateway.GatewayConfig) {
			cfg.Firewall = &gateway.FirewallConfig{Enabled: true, DefaultPolicy: "deny"}
		},
		gateway.ServiceNAT: func(cfg *gateway.GatewayConfig) {
			cfg.NAT = relaunchGatewayConfig().NAT
		},
		gateway.ServiceLoadBalancer: func(cfg *gateway.GatewayConfig) {
			cfg.LoadBalancer = relaunchGatewayConfig().LoadBalancer
		},
		gateway.ServiceNAT64: func(cfg *gateway.GatewayConfig) {
			cfg.NAT64 = &gateway.NAT64Config{
				Enabled: true, TranslatorPort: "nat640",
				Pool4: gateway.NAT64Pool4Config{
					Addresses:      []string{"198.51.100.8-198.51.100.15"},
					PortRangeStart: 61001, PortRangeEnd: 65535,
				},
			}
		},
	}
	for service, enable := range services {
		t.Run(service, func(t *testing.T) {
			config := func() *gateway.GatewayConfig {
				cfg := &gateway.GatewayConfig{
					Enabled: true,
					ID:      "start-order-gw",
					Uplinks: []gateway.UplinkConfig{{Name: "eth0", MTU: 1500}},
					Tunnels: []gateway.TunnelConfig{{
						Name: "gre1", Type: "gre", Local: "192.0.2.1", Remote: "198.51.100.1", TunnelIP: "203.0.113.1/30",
					}},
				}
				enable(cfg)
				return cfg
			}
			ribLauncher := &gatewayLauncher{t: t, build: func() (*gateway.Gateway, error) {
				cfg := config()
				cfg.HostedServices = []string{gateway.ServiceRIB}
				return gateway.NewGateway(cfg)
			}}
			tunnels := &ribTunnels{ribRuns: func() bool {
				child := ribLauncher.child(1)
				if child == nil {
					return false
				}
				select {
				case <-child.done:
					return false
				default:
					return true
				}
			}}
			datapath := &gatewayLauncher{t: t, build: func() (*gateway.Gateway, error) {
				cfg := config()
				cfg.HostedServices = []string{service, gateway.ServiceTunnels}
				cfg.Runtime = gateway.NewTestRuntime()
				cfg.Host = &gateway.HostRuntime{TunnelManager: tunnels, NAT64Driver: idleTranslator{}}
				return gateway.NewGateway(cfg)
			}}
			supervisor := newRelaunchSupervisor(t,
				processLauncher{process.RIBProcess: ribLauncher, "datapath": datapath}, process.Inherited{})

			parent := config()
			parent.Supervisor = supervisor
			gw, err := gateway.NewGateway(parent)
			require.NoError(t, err)
			require.NoError(t, gw.Start(context.Background()))
			for _, name := range []string{gateway.ServiceRIB, service, gateway.ServiceTunnels} {
				assert.True(t, supervisor.ServiceActive(name), name)
			}

			require.NoError(t, gw.Stop(context.Background()))
			require.NoError(t, tunnels.closed, "rib ended before the datapath process")
			<-ribLauncher.child(1).done
			<-datapath.child(1).done
		})
	}
}
