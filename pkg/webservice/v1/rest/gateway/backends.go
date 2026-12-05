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

// BackendAvailability reports which optional gateway backends a
// GatewayService server has wired. A gateway node can run without the load
// balancer, the NAT64 translator or the perf probes; the v1 router asks the
// server through this interface so it can advertise each surface as not
// configured, and answer its routes with the SERVICE_NOT_CONFIGURED 503,
// instead of offering routes that can only fail (#2703 Codex).
//
// A server that does not implement it is taken to have every backend.
type BackendAvailability interface {
	// LoadBalancerConfigured reports whether the /sdn/gateway/lb routes
	// have a load balancer behind them.
	LoadBalancerConfigured() bool
	// NAT64Configured reports whether the /sdn/gateway/nat64 routes have a
	// NAT64 translator behind them.
	NAT64Configured() bool
	// PerfConfigured reports whether the /sdn/gateway/perf routes have a
	// perf service behind them.
	PerfConfigured() bool
}

// The base paths of the three surfaces, relative to the API root, for the
// router's service registry entries.
const (
	LBBasePath    = lbBasePath
	NAT64BasePath = nat64BasePath
	PerfBasePath  = perfBasePath
)
