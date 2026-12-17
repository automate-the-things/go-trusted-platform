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

// Package daemonwire translates the PlatformDaemon service reads
// (ListServices, GetServiceStatus) between the protobuf messages the SDK
// clients use and the name-keyed records the daemon's MCP tools and QUIC
// handlers speak (pkg/api/daemon mcp_helpers.go and quic_service.go): those
// take the service by its name and answer a record with a status string,
// counters and an uptime string, with no type and no health.
package daemonwire

import (
	"fmt"
	"strconv"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// serviceNames are the service names the daemon accepts, those of
// serviceTypeFromName in pkg/api/daemon/service.go.
var serviceNames = map[platformv1.ServiceType]string{
	platformv1.ServiceType_SERVICE_TYPE_TPM:         "tpm",
	platformv1.ServiceType_SERVICE_TYPE_SDN:         "sdn",
	platformv1.ServiceType_SERVICE_TYPE_COMPUTE:     "compute",
	platformv1.ServiceType_SERVICE_TYPE_DNS:         "dns",
	platformv1.ServiceType_SERVICE_TYPE_ACME:        "acme",
	platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE:  "webservice",
	platformv1.ServiceType_SERVICE_TYPE_ATTESTATION: "attestation",
}

// serviceStatuses inverts the daemon's lower-case status strings.
var serviceStatuses = map[string]platformv1.ServiceStatus{
	"stopped":  platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
	"starting": platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
	"running":  platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
	"stopping": platformv1.ServiceStatus_SERVICE_STATUS_STOPPING,
	"error":    platformv1.ServiceStatus_SERVICE_STATUS_ERROR,
}

// ErrUnknownServiceType is a GetServiceStatusRequest whose service type has
// no daemon service name (UNSPECIFIED or a value the SDK does not know).
type ErrUnknownServiceType struct {
	Type platformv1.ServiceType
}

// Error implements the error interface.
func (e ErrUnknownServiceType) Error() string {
	return fmt.Sprintf("service type %s names no daemon service", e.Type)
}

// ErrListFilterUnsupported is a ListServicesRequest carrying a types or
// statuses filter, which the daemon's name-keyed list takes no part of: the
// request is refused rather than silently widened.
type ErrListFilterUnsupported struct{}

// Error implements the error interface.
func (ErrListFilterUnsupported) Error() string {
	return "the daemon service list takes no types or statuses filter"
}

// ErrBadUptime is a service record whose uptime does not parse.
type ErrBadUptime struct {
	Service string
	Err     error
}

// Error implements the error interface.
func (e ErrBadUptime) Error() string {
	return fmt.Sprintf("service %q uptime: %v", e.Service, e.Err)
}

// Unwrap returns the parse error.
func (e ErrBadUptime) Unwrap() error { return e.Err }

// ServiceName returns the daemon's name for the service the request names.
func ServiceName(req *platformv1.GetServiceStatusRequest) (string, error) {
	name, ok := serviceNames[req.GetService()]
	if !ok {
		return "", ErrUnknownServiceType{Type: req.GetService()}
	}
	return name, nil
}

// CheckListRequest refuses a list request that carries a filter.
func CheckListRequest(req *platformv1.ListServicesRequest) error {
	if len(req.GetTypes()) > 0 || len(req.GetStatuses()) > 0 {
		return ErrListFilterUnsupported{}
	}
	return nil
}

// serviceTypeOf maps a daemon service name back to its ServiceType.
func serviceTypeOf(name string) platformv1.ServiceType {
	for t, n := range serviceNames {
		if n == name {
			return t
		}
	}
	return platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED
}

// health derives a service's health from its status as the daemon's gRPC
// handlers do (healthStatusFromServiceStatus in pkg/api/daemon/service.go):
// RUNNING is HEALTHY, ERROR is UNHEALTHY, STARTING and STOPPING are DEGRADED.
func health(s platformv1.ServiceStatus) platformv1.HealthStatus {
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

// Record is one service as the daemon's MCP tools and QUIC handlers answer
// it. StartedAt is the zero time when the service never started.
type Record struct {
	Name       string
	Status     string
	StartedAt  time.Time
	Uptime     string
	StartCount uint64
	StopCount  uint64
	LastError  string
}

// ServiceInfo converts the record into the ServiceInfo the gRPC handlers
// answer: the type follows from the name and the health from the status, and
// the counters and last error go to the metadata keys the gRPC handlers use.
// An unknown status string maps to SERVICE_STATUS_UNSPECIFIED; an uptime
// that does not parse is an error.
func (r Record) ServiceInfo() (*platformv1.ServiceInfo, error) {
	status := serviceStatuses[r.Status]
	info := &platformv1.ServiceInfo{
		Type:   serviceTypeOf(r.Name),
		Name:   r.Name,
		Status: status,
		Health: health(status),
		Metadata: map[string]string{
			"start_count": strconv.FormatUint(r.StartCount, 10),
			"stop_count":  strconv.FormatUint(r.StopCount, 10),
		},
	}
	if r.LastError != "" {
		info.Metadata["last_error"] = r.LastError
	}
	if !r.StartedAt.IsZero() {
		info.StartedAt = timestamppb.New(r.StartedAt)
	}
	if r.Uptime != "" {
		uptime, err := time.ParseDuration(r.Uptime)
		if err != nil {
			return nil, ErrBadUptime{Service: r.Name, Err: err}
		}
		if uptime > 0 {
			info.UptimeSeconds = uint64(uptime / time.Second)
		}
	}
	return info, nil
}

// ListResponse converts records into the ListServicesResponse.
func ListResponse(records []Record) (*platformv1.ListServicesResponse, error) {
	services := make([]*platformv1.ServiceInfo, 0, len(records))
	for _, r := range records {
		info, err := r.ServiceInfo()
		if err != nil {
			return nil, err
		}
		services = append(services, info)
	}
	return &platformv1.ListServicesResponse{Services: services}, nil
}
