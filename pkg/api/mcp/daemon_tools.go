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

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrDaemonServiceNameRequired indicates that a service name parameter is required.
type ErrDaemonServiceNameRequired struct{}

func (e ErrDaemonServiceNameRequired) Error() string {
	return "service name is required"
}

// GRPCStatus classifies the error as InvalidArgument.
func (e ErrDaemonServiceNameRequired) GRPCStatus() *status.Status {
	return status.New(codes.InvalidArgument, e.Error())
}

// registerDaemonTools registers daemon management tools.
func (r *ToolRegistry) registerDaemonTools() {
	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_status",
		Description: "Get daemon status including system info and uptime",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_version",
		Description: "Get daemon version information",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_list_services",
		Description: "List the managed services, optionally only those of the given types and statuses",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"types": map[string]interface{}{
					"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Service names to list (tpm, sdn, compute, dns, acme, webservice, attestation); empty lists every type",
				},
				"statuses": map[string]interface{}{
					"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Statuses to list (stopped, starting, running, stopping, error); empty lists every status",
				},
			},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_get_service",
		Description: "Get status of a specific service",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name": map[string]interface{}{"type": "string", "description": "Service name"},
			},
			"required": []string{"name"},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_list_protocols",
		Description: "List all supported protocol endpoints",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_get_config",
		Description: "Get the daemon configuration, one section or all of them",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"section": map[string]interface{}{"type": "string", "description": "Config section; empty returns every section"},
			},
		},
	})

	r.addTool(mcpwire.ToolDefinition{
		Name:        "platform_daemon_reload_config",
		Description: "Reload the daemon configuration from disk",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	})
}

// executeDaemonStatus returns the daemon status.
func (r *ToolRegistry) executeDaemonStatus(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.DaemonStatus(ctx)
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon status", Err: err}
	}
	return marshalResult(result)
}

// executeDaemonVersion returns the daemon version information.
func (r *ToolRegistry) executeDaemonVersion(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.DaemonVersion(ctx)
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon version", Err: err}
	}
	return marshalResult(result)
}

// executeDaemonListServices lists all managed services.
func (r *ToolRegistry) executeDaemonListServices(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	types, err := daemonListFilterArg(args, "types")
	if err != nil {
		return nil, err
	}
	statuses, err := daemonListFilterArg(args, "statuses")
	if err != nil {
		return nil, err
	}
	var result interface{}
	if len(types) == 0 && len(statuses) == 0 {
		result, err = r.service.DaemonListServices(ctx)
	} else if filterer, ok := r.service.(daemonServiceListFilterer); ok {
		result, err = filterer.DaemonListServicesFiltered(ctx, types, statuses)
	} else {
		// A provider that cannot filter refuses the filter rather than
		// listing every service.
		return nil, errDaemonListFilterUnsupported{}
	}
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon list services", Err: err}
	}
	return marshalResult(result)
}

// errDaemonListFilterArg is a list_services `types` or `statuses` argument
// that is not an array of non-empty strings. It is refused as
// InvalidArgument rather than dropped, so a malformed filter never widens
// the list to every service.
// daemonServiceListFilterer is the optional ServiceProvider extension that
// serves a filtered list_services. ServiceProvider keeps
// DaemonListServices(ctx), so a provider written before the filter still
// implements it; one that does not implement this interface answers a
// filtered call errDaemonListFilterUnsupported (#3463).
type daemonServiceListFilterer interface {
	// DaemonListServicesFiltered lists the managed services of the given
	// service names ("tpm") and lower-case status names ("running"); an
	// empty filter lists every type or status.
	DaemonListServicesFiltered(ctx context.Context, types, statuses []string) (interface{}, error)
}

// errDaemonListFilterUnsupported is a filtered list_services call to a
// provider that cannot filter. It is refused as Unimplemented rather than
// answered with every service.
type errDaemonListFilterUnsupported struct{}

// Error implements the error interface.
func (errDaemonListFilterUnsupported) Error() string {
	return "list services: this service provider cannot filter by types or statuses"
}

// GRPCStatus classifies the error as Unimplemented.
func (e errDaemonListFilterUnsupported) GRPCStatus() *status.Status {
	return status.New(codes.Unimplemented, e.Error())
}

type errDaemonListFilterArg struct {
	key string
}

// Error implements the error interface.
func (e errDaemonListFilterArg) Error() string {
	return "list services: " + e.key + " must be an array of non-empty strings"
}

// GRPCStatus classifies the error as InvalidArgument.
func (e errDaemonListFilterArg) GRPCStatus() *status.Status {
	return status.New(codes.InvalidArgument, e.Error())
}

// daemonListFilterArg reads a list_services filter argument. An absent
// argument is no filter; anything other than an array of non-empty strings,
// a present null included (the schema says array), is
// errDaemonListFilterArg (#3463). A nil slice is that null: it marshals to
// one (#3577). An empty array lists every service.
func daemonListFilterArg(args map[string]interface{}, key string) ([]string, error) {
	raw, ok := args[key]
	if !ok {
		return nil, nil
	}
	var items []interface{}
	switch v := raw.(type) {
	case []string:
		if v == nil {
			return nil, errDaemonListFilterArg{key: key}
		}
		items = make([]interface{}, len(v))
		for i, s := range v {
			items[i] = s
		}
	case []interface{}:
		if v == nil {
			return nil, errDaemonListFilterArg{key: key}
		}
		items = v
	default:
		return nil, errDaemonListFilterArg{key: key}
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, errDaemonListFilterArg{key: key}
		}
		out = append(out, s)
	}
	return out, nil
}

// executeDaemonGetService returns the status of a specific service.
func (r *ToolRegistry) executeDaemonGetService(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	name := getString(args, "name")
	if name == "" {
		return nil, ErrDaemonServiceNameRequired{}
	}
	result, err := r.service.DaemonGetService(ctx, name)
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon get service", Err: err}
	}
	return marshalResult(result)
}

// executeDaemonListProtocols lists all supported protocol endpoints.
func (r *ToolRegistry) executeDaemonListProtocols(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.DaemonListProtocols(ctx)
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon list protocols", Err: err}
	}
	return marshalResult(result)
}

// executeDaemonGetConfig returns the daemon configuration.
func (r *ToolRegistry) executeDaemonGetConfig(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.DaemonGetConfig(ctx, getString(args, "section"))
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon get config", Err: err}
	}
	return marshalResult(result)
}

// executeDaemonReloadConfig reloads the daemon configuration from disk.
func (r *ToolRegistry) executeDaemonReloadConfig(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.DaemonReloadConfig(ctx)
	if err != nil {
		return nil, &mcpwire.WrappedError{Msg: "daemon reload config", Err: err}
	}
	return marshalResult(reloadConfigResponseShape(result))
}

// reloadConfigResponseShape nests a flattened success/message answer under
// "status", the field platformv1.ReloadConfigResponse carries, so the SDK MCP
// adapter decodes the same status object the gRPC method returns. A result
// that already carries "status", or is not a map, passes through unchanged.
func reloadConfigResponseShape(result interface{}) interface{} {
	m, ok := result.(map[string]interface{})
	if !ok {
		return result
	}
	if _, has := m["status"]; has {
		return result
	}
	_, hasSuccess := m["success"]
	_, hasMessage := m["message"]
	if !hasSuccess && !hasMessage {
		return result
	}
	shaped := make(map[string]interface{}, len(m))
	status := map[string]interface{}{}
	for k, v := range m {
		switch k {
		case "success", "message":
			status[k] = v
		default:
			shaped[k] = v
		}
	}
	shaped["status"] = status
	return shaped
}
