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
	"fmt"
	"strconv"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The daemon's OpDaemonGetService handler reads the service's name, as the
// REST route GET /api/v1/services/{service} does, and answers the bare
// QUICDaemonServiceInfo (pkg/api/daemon/quic_service.go). The gRPC request
// carries a ServiceType, so it is sent as that name and the record is
// wrapped back into the gRPC reply (#3381).
func init() {
	methodRequestEncoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = encodeDaemonGetServiceRequest
	methodResponseDecoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = decodeDaemonGetServiceReply
}

// daemonServiceNames are the service names the daemon accepts, those of
// serviceNameFromType and serviceTypeFromName in pkg/api/daemon/service.go.
var daemonServiceNames = map[platformv1.ServiceType]string{
	platformv1.ServiceType_SERVICE_TYPE_TPM:         "tpm",
	platformv1.ServiceType_SERVICE_TYPE_SDN:         "sdn",
	platformv1.ServiceType_SERVICE_TYPE_COMPUTE:     "compute",
	platformv1.ServiceType_SERVICE_TYPE_DNS:         "dns",
	platformv1.ServiceType_SERVICE_TYPE_ACME:        "acme",
	platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE:  "webservice",
	platformv1.ServiceType_SERVICE_TYPE_ATTESTATION: "attestation",
}

// daemonServiceStatuses inverts the daemon's normalizeServiceStatusEnum.
var daemonServiceStatuses = map[string]platformv1.ServiceStatus{
	"stopped":  platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
	"starting": platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
	"running":  platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
	"stopping": platformv1.ServiceStatus_SERVICE_STATUS_STOPPING,
	"error":    platformv1.ServiceStatus_SERVICE_STATUS_ERROR,
}

// daemonServiceRequestWire mirrors the daemon's QUICDaemonServiceRequest.
type daemonServiceRequestWire struct {
	Name string `codec:"name"`
}

// daemonServiceInfoWire mirrors the daemon's QUICDaemonServiceInfo.
type daemonServiceInfoWire struct {
	Name       string `codec:"name"`
	Status     string `codec:"status"`
	StartedAt  int64  `codec:"started_at"`
	Uptime     string `codec:"uptime"`
	StartCount uint64 `codec:"start_count"`
	StopCount  uint64 `codec:"stop_count"`
	LastError  string `codec:"last_error"`
}

// encodeDaemonGetServiceRequest sends the request's ServiceType as the
// daemon's service name. UNSPECIFIED and unknown values are refused before
// the call.
func encodeDaemonGetServiceRequest(args interface{}) (interface{}, error) {
	in, ok := args.(*platformv1.GetServiceStatusRequest)
	if !ok {
		return nil, ErrInvalidArgsType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	name, known := daemonServiceNames[in.GetService()]
	if !known {
		return nil, ErrUnknownDaemonService{Service: in.GetService().String()}
	}
	return &daemonServiceRequestWire{Name: name}, nil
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
	info, err := wire.serviceInfo()
	if err != nil {
		return ErrDecodingFailed{Err: err}
	}
	out.Service = info
	return nil
}

// serviceInfo converts the daemon's record into the proto ServiceInfo, as
// the REST transport does with the same record.
func (w daemonServiceInfoWire) serviceInfo() (*platformv1.ServiceInfo, error) {
	svcStatus := daemonServiceStatuses[w.Status]
	info := &platformv1.ServiceInfo{
		Name:   w.Name,
		Status: svcStatus,
		Health: daemonServiceHealth(svcStatus),
		Metadata: map[string]string{
			"start_count": strconv.FormatUint(w.StartCount, 10),
			"stop_count":  strconv.FormatUint(w.StopCount, 10),
		},
	}
	for t, n := range daemonServiceNames {
		if n == w.Name {
			info.Type = t
		}
	}
	if w.LastError != "" {
		info.Metadata["last_error"] = w.LastError
	}
	if w.StartedAt > 0 {
		info.StartedAt = timestamppb.New(time.Unix(w.StartedAt, 0))
	}
	if w.Uptime != "" {
		uptime, err := time.ParseDuration(w.Uptime)
		if err != nil {
			return nil, fmt.Errorf("service %q uptime: %w", w.Name, err)
		}
		if uptime > 0 {
			info.UptimeSeconds = uint64(uptime / time.Second)
		}
	}
	return info, nil
}

// daemonServiceHealth is the daemon's healthStatusFromServiceStatus.
func daemonServiceHealth(s platformv1.ServiceStatus) platformv1.HealthStatus {
	switch s {
	case platformv1.ServiceStatus_SERVICE_STATUS_RUNNING:
		return platformv1.HealthStatus_HEALTH_STATUS_HEALTHY
	case platformv1.ServiceStatus_SERVICE_STATUS_ERROR:
		return platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY
	case platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
		platformv1.ServiceStatus_SERVICE_STATUS_STOPPING:
		return platformv1.HealthStatus_HEALTH_STATUS_DEGRADED
	default:
		return platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED
	}
}
