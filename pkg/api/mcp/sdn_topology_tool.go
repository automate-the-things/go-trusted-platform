// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package mcp

import (
	"context"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// sdnTopologyTool reads the network topology of every host. Its arguments
// are the gRPC GetNetworkTopologyRequest in protojson form (proto field
// names) and its result is the gRPC response in the same form.
const sdnTopologyTool = "sdn_get_topology"

// SDNTopologyProvider is implemented by a ServiceProvider that serves the
// network topology. The method is the gRPC SDNService's, so sdn_get_topology
// answers and refuses exactly as gRPC does; no other SDN operation is given.
type SDNTopologyProvider interface {
	// SDNGetNetworkTopology answers ErrAppServiceNotConfigured while no SDN
	// service is wired.
	SDNGetNetworkTopology(ctx context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error)
}

// sdnTopologyBinding binds sdn_get_topology to its gRPC method.
var sdnTopologyBinding = grpcToolMethod(SDNTopologyProvider.SDNGetNetworkTopology)

// registerSDNTopologyTool registers sdn_get_topology.
func (r *ToolRegistry) registerSDNTopologyTool() {
	r.addTool(mcpwire.ToolDefinition{
		Name:        sdnTopologyTool,
		Description: "Get the network topology of every host: bridges, ports and the links between them",
		InputSchema: sdnTopologyBinding.schema(),
	})
}

// executeSDNGetTopology runs sdn_get_topology. The servicer decides from the
// caller in ctx which hosts, bridges and ports the answer holds.
func (r *ToolRegistry) executeSDNGetTopology(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	provider, ok := r.service.(SDNTopologyProvider)
	if !ok {
		return nil, ErrAppServiceNotConfigured{Service: "sdn"}
	}
	return sdnTopologyBinding.call(provider, ctx, args)
}
