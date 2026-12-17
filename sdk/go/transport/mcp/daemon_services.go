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
	"fmt"
	"strconv"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The daemon's platform_daemon_get_service tool takes the service's name,
// as the REST route GET /api/v1/services/{service} does, and answers the
// bare service record of mcpServiceInfoMap (pkg/api/daemon/mcp_helpers.go).
// The gRPC request carries a ServiceType, so it is sent as that name and
// the record is wrapped back into the gRPC reply (#3381).
func init() {
	mcpArgBuilders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = buildDaemonGetServiceArgs
	mcpReplyDecoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = decodeDaemonGetServiceResult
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

// daemonServiceStatuses inverts the daemon's mcpServiceStatusString.
var daemonServiceStatuses = map[string]platformv1.ServiceStatus{
	"stopped":  platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
	"starting": platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
	"running":  platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
	"stopping": platformv1.ServiceStatus_SERVICE_STATUS_STOPPING,
	"error":    platformv1.ServiceStatus_SERVICE_STATUS_ERROR,
}

// daemonServiceInfoWire is the record mcpServiceInfoMap answers.
type daemonServiceInfoWire struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	StartCount uint64 `json:"startCount"`
	StopCount  uint64 `json:"stopCount"`
	StartedAt  int64  `json:"startedAt"`
	Uptime     string `json:"uptime"`
	LastError  string `json:"lastError"`
}

// buildDaemonGetServiceArgs sends the request's ServiceType as the daemon's
// service name. UNSPECIFIED and unknown values are refused before the call.
func buildDaemonGetServiceArgs(args interface{}) (map[string]interface{}, error) {
	req, ok := args.(*platformv1.GetServiceStatusRequest)
	if !ok {
		return nil, ErrUnexpectedArgsType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	name, known := daemonServiceNames[req.GetService()]
	if !known {
		return nil, ErrUnknownDaemonService{Service: req.GetService().String()}
	}
	return map[string]interface{}{"name": name}, nil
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
	var wire daemonServiceInfoWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	info, err := wire.serviceInfo()
	if err != nil {
		return ErrUnmarshalFailed{Err: err}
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
		info.StartedAt = timestamppb.New(time.UnixMilli(w.StartedAt))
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
