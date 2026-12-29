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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// ResourceRegistry manages MCP resources and their retrieval.
type ResourceRegistry struct {
	service   ServiceProvider
	logger    *logging.Logger
	resources []mcpwire.ResourceDefinition
}

// NewResourceRegistry creates a new resource registry.
func NewResourceRegistry(svc ServiceProvider, log *logging.Logger) *ResourceRegistry {
	r := &ResourceRegistry{
		service:   svc,
		logger:    log,
		resources: make([]mcpwire.ResourceDefinition, 0, 20),
	}

	// Register all resources
	r.registerResources()

	return r
}

// registerResources registers all available platform resources.
func (r *ResourceRegistry) registerResources() {
	// vTPM resources
	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://vtpm/list",
		Name:        "vTPM Instances",
		Description: "List of all virtual TPM instances",
		MimeType:    "application/json",
	})

	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://vtpm/{name}",
		Name:        "vTPM Instance",
		Description: "Details of a specific vTPM instance",
		MimeType:    "application/json",
	})

	// DNS resources
	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://dns/zones",
		Name:        "DNS Zones",
		Description: "List of all DNS zones",
		MimeType:    "application/json",
	})

	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://dns/zone/{zone}",
		Name:        "DNS Zone Records",
		Description: "Records in a specific DNS zone",
		MimeType:    "application/json",
	})

	// Device resources
	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://device/list",
		Name:        "Device List",
		Description: "List of all registered devices",
		MimeType:    "application/json",
	})

	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://device/{id}",
		Name:        "Device Details",
		Description: "Details of a specific device",
		MimeType:    "application/json",
	})

	// SDN resources
	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://sdn/bridges",
		Name:        "OVS Bridges",
		Description: "List of all OVS bridges",
		MimeType:    "application/json",
	})

	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://sdn/policies",
		Name:        "Network Policies",
		Description: "List of all network policies",
		MimeType:    "application/json",
	})

	// Platform resources
	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://health",
		Name:        "Platform Health",
		Description: "Platform health status",
		MimeType:    "application/json",
	})

	r.addResource(mcpwire.ResourceDefinition{
		URI:         "platform://status",
		Name:        "Platform Status",
		Description: "Comprehensive platform status including all services",
		MimeType:    "application/json",
	})
}

// addResource adds a resource definition to the registry.
func (r *ResourceRegistry) addResource(resource mcpwire.ResourceDefinition) {
	r.resources = append(r.resources, resource)
}

// ListResources returns all registered resources.
func (r *ResourceRegistry) ListResources() []mcpwire.ResourceDefinition {
	return r.resources
}

// ReadResource reads a resource by URI and returns its content.
func (r *ResourceRegistry) ReadResource(ctx context.Context, uri string) (interface{}, error) {
	r.logger.Debug("Reading resource", "uri", uri)

	// Parse URI and route to appropriate handler
	if !strings.HasPrefix(uri, "platform://") {
		return nil, ErrInvalidArgument{Msg: fmt.Sprintf("invalid resource URI: %s", uri)}
	}

	path := strings.TrimPrefix(uri, "platform://")
	parts := strings.Split(path, "/")

	if len(parts) == 0 {
		return nil, ErrInvalidArgument{Msg: fmt.Sprintf("invalid resource path: %s", path)}
	}

	switch parts[0] {
	case "vtpm":
		return r.readVTPMResource(ctx, parts[1:])
	case "dns":
		return r.readDNSResource(ctx, parts[1:])
	case "device":
		return r.readDeviceResource(ctx, parts[1:])
	case "sdn":
		return r.readSDNResource(ctx, parts[1:])
	case "health":
		return r.readHealthResource(ctx)
	case "status":
		return r.readStatusResource(ctx)
	default:
		return nil, ErrInvalidArgument{Msg: fmt.Sprintf("unknown resource type: %s", parts[0])}
	}
}

func (r *ResourceRegistry) readVTPMResource(ctx context.Context, parts []string) (interface{}, error) {
	if len(parts) == 0 || parts[0] == "list" {
		// List all vTPM instances
		instances, err := r.service.VTPMList(ctx, nil)
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(instances)
	}

	// Get a specific vTPM bundle by name through the ServiceProvider,
	// which delegates to the real per-instance vTPM metadata
	// (bundle identity, tpm_socket, nvram path, running state).
	instance, err := r.service.VTPMGet(ctx, parts[0])
	if err != nil {
		return nil, err
	}
	return r.formatResourceContent(instance)
}

func (r *ResourceRegistry) readDNSResource(ctx context.Context, parts []string) (interface{}, error) {
	if len(parts) == 0 || parts[0] == "zones" {
		// List all zones
		zones, err := r.service.DNSListZones(ctx)
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(zones)
	}

	if parts[0] == "zone" && len(parts) > 1 {
		// List records in zone
		records, err := r.service.DNSListRecords(ctx, parts[1])
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(records)
	}

	return nil, ErrInvalidArgument{Msg: "invalid DNS resource path"}
}

func (r *ResourceRegistry) readDeviceResource(ctx context.Context, parts []string) (interface{}, error) {
	if len(parts) == 0 || parts[0] == "list" {
		// List all devices
		devices, err := r.service.DeviceList(ctx, nil)
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(devices)
	}

	// Get specific device
	device, err := r.service.DeviceGet(ctx, parts[0])
	if err != nil {
		return nil, err
	}
	return r.formatResourceContent(device)
}

func (r *ResourceRegistry) readSDNResource(ctx context.Context, parts []string) (interface{}, error) {
	if len(parts) == 0 || parts[0] == "bridges" {
		// List all bridges
		bridges, err := r.service.SDNListBridges(ctx)
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(bridges)
	}

	if parts[0] == "policies" {
		// List all policies
		policies, err := r.service.SDNListPolicies(ctx, "", "")
		if err != nil {
			return nil, err
		}
		return r.formatResourceContent(policies)
	}

	return nil, ErrInvalidArgument{Msg: "invalid SDN resource path"}
}

func (r *ResourceRegistry) readHealthResource(ctx context.Context) (interface{}, error) {
	health, err := r.service.Health(ctx)
	if err != nil {
		return nil, err
	}
	return r.formatResourceContent(health)
}

// statusPart is one part of the platform status: the key it is shown under
// and the call that produces its value.
type statusPart struct {
	key  string
	read func(context.Context) (interface{}, error)
}

// statusParts lists the parts of the platform status resource.
func (r *ResourceRegistry) statusParts() []statusPart {
	return []statusPart{
		{"health", r.service.Health},
		{"vtpm_count", func(ctx context.Context) (interface{}, error) {
			vtpms, err := r.service.VTPMList(ctx, nil)
			return len(vtpms), err
		}},
		{"device_count", func(ctx context.Context) (interface{}, error) {
			devices, err := r.service.DeviceList(ctx, nil)
			return len(devices), err
		}},
		{"dns_zones_count", func(ctx context.Context) (interface{}, error) {
			zones, err := r.service.DNSListZones(ctx)
			return len(zones), err
		}},
		{"sdn_bridges_count", func(ctx context.Context) (interface{}, error) {
			bridges, err := r.service.SDNListBridges(ctx)
			return len(bridges), err
		}},
	}
}

// readStatusResource gathers the platform status from all services. A part
// whose call fails does not fail the resource: the "errors" object, present
// only when a part failed, holds its error under the key the part has when it
// succeeds, with the code and text a direct read of that part answers.
func (r *ResourceRegistry) readStatusResource(ctx context.Context) (interface{}, error) {
	status := make(map[string]interface{})
	failed := make(map[string]mcpwire.JSONRPCError)

	for _, part := range r.statusParts() {
		value, err := part.read(ctx)
		if err != nil {
			r.logger.Error(err, "resource", "platform://status", "part", part.key)
			failed[part.key] = mcpwire.JSONRPCError{Code: toolErrorCode(err), Message: err.Error()}
			continue
		}
		status[part.key] = value
	}

	if len(failed) > 0 {
		status["errors"] = failed
	}

	return r.formatResourceContent(status)
}

// formatResourceContent formats resource content for MCP response.
func (r *ResourceRegistry) formatResourceContent(data interface{}) (interface{}, error) {
	// Convert to JSON for consistent formatting
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"contents": []map[string]interface{}{
			{
				"uri":      "platform://resource",
				"mimeType": "application/json",
				"text":     string(jsonData),
			},
		},
	}, nil
}
