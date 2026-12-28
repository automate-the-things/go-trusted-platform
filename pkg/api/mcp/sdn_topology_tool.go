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
// gRPC SDNService. sdn_get_topology calls that servicer, so it answers and
// refuses exactly as gRPC does.
type SDNTopologyProvider interface {
	// SDNServiceServer returns the gRPC SDNService servicer, or nil while no
	// SDN service is wired.
	SDNServiceServer() platformv1.SDNServiceServer
}

// sdnTopologyBinding binds sdn_get_topology to its gRPC method.
var sdnTopologyBinding = grpcToolMethod(platformv1.SDNServiceServer.GetNetworkTopology)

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
	var server platformv1.SDNServiceServer
	if provider, ok := r.service.(SDNTopologyProvider); ok {
		server = provider.SDNServiceServer()
	}
	if server == nil {
		return nil, ErrAppServiceNotConfigured{Service: "sdn"}
	}
	return sdnTopologyBinding.call(server, ctx, args)
}
