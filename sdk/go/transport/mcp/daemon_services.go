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
	"encoding/json"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/internal/daemonwire"
)

// The daemon's platform_daemon_get_service tool takes the service by its
// string "name", not the ServiceType enum the gRPC request carries, and both
// service tools answer camelCase records with a status string, counters and
// an uptime string (pkg/api/daemon/mcp_helpers.go mcpServiceInfoMap). The
// translations below give the MCP client the replies gRPC answers (#3384).
func init() {
	mcpArgBuilders[platformv1.PlatformDaemon_ListServices_FullMethodName] = buildDaemonListServicesArgs
	mcpArgBuilders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = buildDaemonGetServiceArgs
	mcpReplyDecoders[platformv1.PlatformDaemon_ListServices_FullMethodName] = decodeDaemonListServicesResult
	mcpReplyDecoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = decodeDaemonGetServiceResult
}

// daemonServiceRecordJSON is one service as the daemon's MCP tools answer it.
type daemonServiceRecordJSON struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	StartedAt  int64  `json:"startedAt"`
	Uptime     string `json:"uptime"`
	StartCount uint64 `json:"startCount"`
	StopCount  uint64 `json:"stopCount"`
	LastError  string `json:"lastError"`
	// StartedAtNanos is the sub-second part of the start time; a daemon
	// that does not send it leaves the millisecond startedAt (#3429).
	StartedAtNanos *int64 `json:"startedAtNanos"`
}

func (r daemonServiceRecordJSON) record() daemonwire.Record {
	rec := daemonwire.Record{
		Name:       r.Name,
		Status:     r.Status,
		Uptime:     r.Uptime,
		StartCount: r.StartCount,
		StopCount:  r.StopCount,
		LastError:  r.LastError,
	}
	if r.StartedAt > 0 {
		rec.StartedAt = time.UnixMilli(r.StartedAt)
		if r.StartedAtNanos != nil {
			rec.StartedAt = time.Unix(r.StartedAt/1000, *r.StartedAtNanos)
		}
	}
	return rec
}

// buildDaemonListServicesArgs carries the request's filter as service and
// status names; the daemon applies it in the shared ListServices, so the
// list matches gRPC's (#3429).
func buildDaemonListServicesArgs(args interface{}) (map[string]interface{}, error) {
	req, ok := args.(*platformv1.ListServicesRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	out := map[string]interface{}{}
	types, statuses := daemonwire.ListFilter(req)
	if len(types) > 0 {
		out["types"] = types
	}
	if len(statuses) > 0 {
		out["statuses"] = statuses
	}
	return out, nil
}

// buildDaemonGetServiceArgs names the requested service by its daemon name.
func buildDaemonGetServiceArgs(args interface{}) (map[string]interface{}, error) {
	req, ok := args.(*platformv1.GetServiceStatusRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	name, err := daemonwire.ServiceName(req)
	if err != nil {
		return nil, errUnknownDaemonService{Service: req.GetService().String()}
	}
	return map[string]interface{}{"name": name}, nil
}

func decodeDaemonListServicesResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.ListServicesResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	data, err := resultJSON(result)
	if err != nil {
		return err
	}
	var wire struct {
		Services []daemonServiceRecordJSON `json:"services"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	records := make([]daemonwire.Record, 0, len(wire.Services))
	for _, r := range wire.Services {
		records = append(records, r.record())
	}
	decoded, err := daemonwire.ListResponse(records)
	if err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	out.Services = decoded.Services
	return nil
}

// decodeDaemonGetServiceResult wraps the daemon's bare service record into
// the GetServiceStatusResponse.
func decodeDaemonGetServiceResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.GetServiceStatusResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	data, err := resultJSON(result)
	if err != nil {
		return err
	}
	var wire daemonServiceRecordJSON
	if err := json.Unmarshal(data, &wire); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	info, err := wire.record().ServiceInfo()
	if err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	out.Service = info
	return nil
}
