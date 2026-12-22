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

package quic

import (
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/internal/daemonwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// The daemon's QUIC get-service handler takes the service by its string
// "name", not the ServiceType enum the gRPC request carries, and both service
// handlers answer records with a status string, counters, Unix-second start
// times with their nanoseconds and an uptime string (pkg/api/daemon/quic_service.go
// QUICDaemonServiceInfo). The mirror structs below carry the server's codec
// tags, which are the wire contract, so the QUIC client gets the replies gRPC
// answers (#3384).
func init() {
	methodRequestEncoders[platformv1.PlatformDaemon_ListServices_FullMethodName] = encodeDaemonListServicesRequest
	methodRequestEncoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = encodeDaemonGetServiceRequest
	methodResponseDecoders[platformv1.PlatformDaemon_ListServices_FullMethodName] = decodeDaemonListServicesReply
	methodResponseDecoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = decodeDaemonGetServiceReply
}

// daemonServiceRequestWire mirrors the server's QUICDaemonServiceRequest.
type daemonServiceRequestWire struct {
	Name string `codec:"name"`
}

// daemonServiceInfoWire mirrors the server's QUICDaemonServiceInfo.
type daemonServiceInfoWire struct {
	Name       string `codec:"name"`
	Status     string `codec:"status"`
	StartedAt  int64  `codec:"started_at"`
	Uptime     string `codec:"uptime"`
	StartCount uint64 `codec:"start_count"`
	StopCount  uint64 `codec:"stop_count"`
	LastError  string `codec:"last_error"`
	// StartedAtNanos is the sub-second part of the start time (#3429).
	StartedAtNanos int32 `codec:"started_at_nanos"`
}

// daemonListServicesWire mirrors the server's QUICDaemonListServicesResponse.
type daemonListServicesWire struct {
	Services []daemonServiceInfoWire `codec:"services"`
}

func (w daemonServiceInfoWire) record() daemonwire.Record {
	rec := daemonwire.Record{
		Name:       w.Name,
		Status:     w.Status,
		Uptime:     w.Uptime,
		StartCount: w.StartCount,
		StopCount:  w.StopCount,
		LastError:  w.LastError,
	}
	if w.StartedAt > 0 {
		rec.StartedAt = time.Unix(w.StartedAt, int64(w.StartedAtNanos))
	}
	return rec
}

// daemonListServicesRequestWire mirrors the server's
// quicDaemonListServicesRequest (pkg/api/daemon).
type daemonListServicesRequestWire struct {
	Types    []string `codec:"types"`
	Statuses []string `codec:"statuses"`
}

// encodeDaemonListServicesRequest carries the request's filter as service
// and status names; the daemon applies it in the shared ListServices, so
// the list matches gRPC's (#3429).
func encodeDaemonListServicesRequest(args interface{}) (interface{}, error) {
	req, ok := args.(*platformv1.ListServicesRequest)
	if !ok {
		return nil, ErrInvalidArgsType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	types, statuses := daemonwire.ListFilter(req)
	return &daemonListServicesRequestWire{Types: types, Statuses: statuses}, nil
}

// encodeDaemonGetServiceRequest names the requested service by its daemon
// name.
func encodeDaemonGetServiceRequest(args interface{}) (interface{}, error) {
	req, ok := args.(*platformv1.GetServiceStatusRequest)
	if !ok {
		return nil, ErrInvalidArgsType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	name, err := daemonwire.ServiceName(req)
	if err != nil {
		return nil, errUnknownDaemonService{Service: req.GetService().String()}
	}
	return &daemonServiceRequestWire{Name: name}, nil
}

func decodeDaemonListServicesReply(payload []byte, reply interface{}) error {
	out, ok := reply.(*platformv1.ListServicesResponse)
	if !ok {
		return ErrInvalidReplyType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	var wire daemonListServicesWire
	if err := quicwire.DecodePayload(payload, &wire); err != nil {
		return ErrDecodingFailed{Err: err}
	}
	records := make([]daemonwire.Record, 0, len(wire.Services))
	for _, w := range wire.Services {
		records = append(records, w.record())
	}
	decoded, err := daemonwire.ListResponse(records)
	if err != nil {
		return ErrDecodingFailed{Err: err}
	}
	out.Services = decoded.Services
	return nil
}

// decodeDaemonGetServiceReply wraps the daemon's bare service record into
// the GetServiceStatusResponse.
func decodeDaemonGetServiceReply(payload []byte, reply interface{}) error {
	out, ok := reply.(*platformv1.GetServiceStatusResponse)
	if !ok {
		return ErrInvalidReplyType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	var wire daemonServiceInfoWire
	if err := quicwire.DecodePayload(payload, &wire); err != nil {
		return ErrDecodingFailed{Err: err}
	}
	info, err := wire.record().ServiceInfo()
	if err != nil {
		return ErrDecodingFailed{Err: err}
	}
	out.Service = info
	return nil
}
