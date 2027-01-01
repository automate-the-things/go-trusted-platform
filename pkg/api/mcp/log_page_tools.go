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
	"maps"
	"slices"

	"google.golang.org/protobuf/encoding/protojson"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// defaultLogTail is how many entries vm_logs and container_logs answer when
// the call names neither a page nor a tail.
const defaultLogTail = 100

// logPageArguments are the arguments that ask a log tool for a page. They are
// the fields of the gRPC page requests.
var logPageArguments = []string{"since", "until", "lines", "cursor"}

// logPageJSON renders a page with every field, so that end is there when it
// is false and entries when it is empty.
var logPageJSON = protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}

// ContainerLogTail is the end of a container's log.
type ContainerLogTail struct {
	// Text is the log as one string, one line per entry.
	Text string

	// Page holds the same entries and the cursor after them.
	Page *platformv1.ReadLogsResponse
}

// ContainerLogTailer is a ServiceProvider that gives the end of a container's
// log together with its entries and the cursor after them. container_logs
// answers the text alone for a provider without it.
type ContainerLogTailer interface {
	ContainerLogTail(ctx context.Context, id string, stdout, stderr bool, tail string, timestamps bool) (*ContainerLogTail, error)
}

// logPageProperties adds the page arguments to a log tool's own arguments.
func logPageProperties(own map[string]interface{}) map[string]interface{} {
	properties := map[string]interface{}{
		"since":  map[string]interface{}{"type": "string", "description": "Only entries at or after this time (RFC 3339)"},
		"until":  map[string]interface{}{"type": "string", "description": "Only entries at or before this time (RFC 3339)"},
		"lines":  map[string]interface{}{"type": "integer", "description": "Most entries in the page, 1 to 5000 (0 = 500)"},
		"cursor": map[string]interface{}{"type": "string", "description": "next_cursor of the page before; empty starts at the oldest entry"},
	}
	maps.Copy(properties, own)
	return properties
}

// logPageAsked reports whether args ask for a page. A page starts at a
// position and a tail at the end, so a call that names both is refused.
func logPageAsked(args map[string]interface{}, tail string) (bool, error) {
	named := func(key string) bool {
		_, ok := args[key]
		return ok
	}
	if !slices.ContainsFunc(logPageArguments, named) {
		return false, nil
	}
	if named(tail) {
		return false, ErrInvalidArgument{Msg: tail + " cannot be used with since, until, lines or cursor"}
	}
	return true, nil
}

// logPageRequestArgs gives the fields of a page request that args name.
func logPageRequestArgs(id string, args map[string]interface{}) map[string]interface{} {
	fields := map[string]interface{}{"id": id}
	for _, key := range logPageArguments {
		if v, ok := args[key]; ok {
			fields[key] = v
		}
	}
	return fields
}

// readVMLogPage answers vm_logs with the page ReadVMLogs gives.
func (r *ToolRegistry) readVMLogPage(ctx context.Context, vmID string, args map[string]interface{}) (interface{}, error) {
	server := r.computeServiceServer()
	if server == nil {
		return nil, ErrVMComputeNotConfigured
	}
	req := &platformv1.ReadVMLogsRequest{}
	if err := decodeAppToolArgs(logPageRequestArgs(vmID, args), req); err != nil {
		return nil, err
	}
	page, err := server.ReadVMLogs(ctx, req)
	if err != nil {
		return nil, err
	}
	return encodeLogPage(page)
}

// readContainerLogPage answers container_logs with the page ReadContainerLogs
// gives.
func (r *ToolRegistry) readContainerLogPage(ctx context.Context, id string, stdout, stderr bool, args map[string]interface{}) (interface{}, error) {
	server := r.computeServiceServer()
	if server == nil {
		return nil, ErrContainerServiceUnavailable
	}
	fields := logPageRequestArgs(id, args)
	fields["stdout"], fields["stderr"] = stdout, stderr
	req := &platformv1.ReadContainerLogsRequest{}
	if err := decodeAppToolArgs(fields, req); err != nil {
		return nil, err
	}
	page, err := server.ReadContainerLogs(ctx, req)
	if err != nil {
		return nil, err
	}
	return encodeLogPage(page)
}

// encodeLogPage renders a page as a tool result: entries, next_cursor, end.
func encodeLogPage(page *platformv1.ReadLogsResponse) (map[string]interface{}, error) {
	data, err := logPageJSON.Marshal(page)
	if err != nil {
		return nil, ErrAppResultEncoding{Cause: err}
	}
	result := map[string]interface{}{}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, ErrAppResultEncoding{Cause: err}
	}
	return result, nil
}
