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

package rest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// daemonServicesBasePath is the daemon REST server's service-control root
// (pkg/api/daemon/rest_service.go, RESTServer.registerRoutes). The
// webservice router serves nothing under it.
const daemonServicesBasePath = "/api/v1/services"

// daemonServiceNames are the {service} names the daemon accepts, those of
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

// daemonServiceStatuses inverts the daemon's serviceStatusStringMap
// (pkg/api/daemon/rest_service.go).
var daemonServiceStatuses = map[string]platformv1.ServiceStatus{
	"stopped":  platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
	"starting": platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
	"running":  platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
	"stopping": platformv1.ServiceStatus_SERVICE_STATUS_STOPPING,
	"error":    platformv1.ServiceStatus_SERVICE_STATUS_ERROR,
}

// daemonServiceInfoWire is the daemon's bare ServiceInfoResponse.
type daemonServiceInfoWire struct {
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	StartedAt  time.Time `json:"started_at"`
	Uptime     string    `json:"uptime"`
	StartCount uint64    `json:"start_count"`
	StopCount  uint64    `json:"stop_count"`
	LastError  string    `json:"last_error"`
}

// daemonServicesListWire is the daemon's bare ServicesListResponse.
type daemonServicesListWire struct {
	Services []daemonServiceInfoWire `json:"services"`
}

// restConflictCodes maps a gRPC full method name to the code a 409 from its
// REST route takes, given the envelope's error message, where the generic
// POST-409-is-AlreadyExists rule would break parity (docs/SPEC.md).
// A 409 from AttestDevice is the challenge refusing (FailedPrecondition, #2136).
// A 409 from the PXE service's start or stop is its state refusing (FailedPrecondition over gRPC).
// A 409 from PXE Authorize is the device's state refusing it (FailedPrecondition over gRPC).
// A 409 from PXE UpdateState is the device's state refusing the transition (FailedPrecondition over gRPC).
// A 409 from PXE Quarantine, Retry or SetDeviceEnrolled is the device's state
// refusing it (FailedPrecondition over gRPC). PXE RegisterDevice keeps the
// generic rule: its 409 is a duplicate device (AlreadyExists over gRPC).
var restConflictCodes = map[string]func(message string) codes.Code{
	platformv1.DeviceService_AttestDevice_FullMethodName:   alwaysFailedPrecondition,
	platformv1.PXEService_StartService_FullMethodName:      alwaysFailedPrecondition,
	platformv1.PXEService_StopService_FullMethodName:       alwaysFailedPrecondition,
	platformv1.PXEService_Authorize_FullMethodName:         alwaysFailedPrecondition,
	platformv1.PXEService_UpdateState_FullMethodName:       alwaysFailedPrecondition,
	platformv1.PXEService_Quarantine_FullMethodName:        alwaysFailedPrecondition,
	platformv1.PXEService_Retry_FullMethodName:             alwaysFailedPrecondition,
	platformv1.PXEService_SetDeviceEnrolled_FullMethodName: alwaysFailedPrecondition,
	// The BMC handler's 409 on a user enable or disable is the refusal to
	// change the profile's connection account, FailedPrecondition on gRPC.
	platformv1.BMCService_EnableUser_FullMethodName:  alwaysFailedPrecondition,
	platformv1.BMCService_DisableUser_FullMethodName: alwaysFailedPrecondition,
}

// alwaysFailedPrecondition is the conflict code of a route whose every 409
// is the service's state refusing the action.
func alwaysFailedPrecondition(string) codes.Code { return codes.FailedPrecondition }

func init() {
	serviceParam := []pathParam{{placeholder: "{service}", field: "service", encode: encodeDaemonServiceName}}

	// The list filter travels as the daemon's comma-separated types and
	// statuses query parameters, which the daemon applies as gRPC does
	// (docs/SPEC.md, #3463).
	templatedRouteTable[platformv1.PlatformDaemon_ListServices_FullMethodName] = templatedRoute{
		path:   daemonServicesBasePath,
		method: http.MethodGet,
		queryParams: []queryParam{
			{name: "types", field: "types", encode: encodeDaemonServiceTypesQuery},
			{name: "statuses", field: "statuses", encode: encodeDaemonServiceStatusesQuery},
		},
		checkRequest: checkDaemonListServices,
	}
	templatedRouteTable[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = templatedRoute{
		path:       daemonServicesBasePath + "/{service}",
		method:     http.MethodGet,
		pathParams: serviceParam,
	}

	restResponseDecoders[platformv1.PlatformDaemon_ListServices_FullMethodName] = decodeDaemonListServices
	restResponseDecoders[platformv1.PlatformDaemon_GetServiceStatus_FullMethodName] = decodeDaemonServiceStatus

	restReplyCompleters[platformv1.PlatformDaemon_ListServices_FullMethodName] = completeDaemonListServices
}

// encodeDaemonServiceName renders a ServiceType as the daemon's {service}
// name. UNSPECIFIED and unknown values render "", which refuses the request.
func encodeDaemonServiceName(v protoreflect.Value) string {
	return daemonServiceNames[platformv1.ServiceType(v.Enum())]
}

// daemonServiceTypeOf maps a daemon service name back to its ServiceType.
func daemonServiceTypeOf(name string) platformv1.ServiceType {
	for t, n := range daemonServiceNames {
		if n == name {
			return t
		}
	}
	return platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED
}

// checkDaemonListServices refuses a request that is not a
// ListServicesRequest before its filter is read into the query, and reads a
// typed nil one as the empty request, which lists every service. A type or
// status with no daemon name is refused here, as gRPC refuses it, because a
// daemon that ignores the query would not (#3577).
func checkDaemonListServices(args interface{}) (proto.Message, error) {
	in, ok := args.(*platformv1.ListServicesRequest)
	if !ok {
		return nil, ErrUnexpectedRequestType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	if in == nil {
		return &platformv1.ListServicesRequest{}, nil
	}
	for _, t := range in.GetTypes() {
		if _, ok := daemonServiceNames[t]; !ok {
			return nil, errDaemonListFilterValue{field: "type", value: t.String()}
		}
	}
	for _, st := range in.GetStatuses() {
		if daemonServiceStatusName(st) == "" {
			return nil, errDaemonListFilterValue{field: "status", value: st.String()}
		}
	}
	return in, nil
}

// errDaemonListFilterValue is a ListServicesRequest filter value with no
// daemon name. Callers receive it as codes.InvalidArgument.
type errDaemonListFilterValue struct {
	field string
	value string
}

// Error implements the error interface.
func (e errDaemonListFilterValue) Error() string {
	return "list services: " + e.field + " filter value " + e.value + " names no daemon service " + e.field
}

// completeDaemonListServices drops the services the request's filter does
// not match. A daemon older than the filter (v0.2.1-alpha) ignores the query
// and answers every service, so the filter is applied to its complete list
// here; a daemon that filters has nothing left to drop (#3577).
func completeDaemonListServices(args, reply interface{}) {
	in, ok := args.(*platformv1.ListServicesRequest)
	if !ok {
		return
	}
	out, ok := reply.(*platformv1.ListServicesResponse)
	if !ok {
		return
	}
	types, statuses := in.GetTypes(), in.GetStatuses()
	out.Services = slices.DeleteFunc(out.Services, func(svc *platformv1.ServiceInfo) bool {
		return (len(types) > 0 && !slices.Contains(types, svc.GetType())) ||
			(len(statuses) > 0 && !slices.Contains(statuses, svc.GetStatus()))
	})
}

// daemonServiceStatusName is the daemon's lower-case name of a status, or
// "" for a status it has no name for.
func daemonServiceStatusName(st platformv1.ServiceStatus) string {
	for name, known := range daemonServiceStatuses {
		if known == st {
			return name
		}
	}
	return ""
}

// encodeDaemonServiceTypesQuery renders a ListServicesRequest's types as
// the daemon's comma-separated service names. checkDaemonListServices has
// refused a type with no name.
func encodeDaemonServiceTypesQuery(v protoreflect.Value) string {
	list := v.List()
	names := make([]string, 0, list.Len())
	for i := 0; i < list.Len(); i++ {
		names = append(names, daemonServiceNames[platformv1.ServiceType(list.Get(i).Enum())])
	}
	return strings.Join(names, ",")
}

// encodeDaemonServiceStatusesQuery renders a ListServicesRequest's statuses
// as the daemon's comma-separated lower-case status names.
// checkDaemonListServices has refused a status with no name.
func encodeDaemonServiceStatusesQuery(v protoreflect.Value) string {
	list := v.List()
	names := make([]string, 0, list.Len())
	for i := 0; i < list.Len(); i++ {
		names = append(names, daemonServiceStatusName(platformv1.ServiceStatus(list.Get(i).Enum())))
	}
	return strings.Join(names, ",")
}

// daemonServiceHealth derives a service's health from its status. It copies
// healthStatusFromServiceStatus in the daemon's gRPC service
// (pkg/api/daemon/service.go), since sdk/go imports nothing from the root
// module: RUNNING is HEALTHY, ERROR is UNHEALTHY, STARTING and STOPPING are
// DEGRADED, and any other status is UNSPECIFIED.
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

// serviceInfo converts the daemon's wire record into the proto ServiceInfo.
// An unknown status string maps to SERVICE_STATUS_UNSPECIFIED; Health is
// derived from the decoded status as the gRPC handlers derive it; an
// unparsable uptime is an error.
func (w daemonServiceInfoWire) serviceInfo() (*platformv1.ServiceInfo, error) {
	status := daemonServiceStatuses[w.Status]
	info := &platformv1.ServiceInfo{
		Type:   daemonServiceTypeOf(w.Name),
		Name:   w.Name,
		Status: status,
		Health: daemonServiceHealth(status),
		Metadata: map[string]string{
			"start_count": strconv.FormatUint(w.StartCount, 10),
			"stop_count":  strconv.FormatUint(w.StopCount, 10),
		},
	}
	if w.LastError != "" {
		info.Metadata["last_error"] = w.LastError
	}
	if !w.StartedAt.IsZero() {
		info.StartedAt = timestamppb.New(w.StartedAt)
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

func decodeDaemonServiceInfo(raw []byte) (*platformv1.ServiceInfo, error) {
	var wire daemonServiceInfoWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	info, err := wire.serviceInfo()
	if err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return info, nil
}

func decodeDaemonListServices(raw []byte, reply interface{}) error {
	out, ok := reply.(*platformv1.ListServicesResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.PlatformDaemon_ListServices_FullMethodName}
	}
	var wire daemonServicesListWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	services := make([]*platformv1.ServiceInfo, 0, len(wire.Services))
	for _, w := range wire.Services {
		info, err := w.serviceInfo()
		if err != nil {
			return ErrUnmarshalFailed{Err: err}
		}
		services = append(services, info)
	}
	out.Services = services
	return nil
}

func decodeDaemonServiceStatus(raw []byte, reply interface{}) error {
	out, ok := reply.(*platformv1.GetServiceStatusResponse)
	if !ok {
		return ErrUnexpectedReplyType{Method: platformv1.PlatformDaemon_GetServiceStatus_FullMethodName}
	}
	info, err := decodeDaemonServiceInfo(raw)
	if err != nil {
		return err
	}
	out.Service = info
	return nil
}
