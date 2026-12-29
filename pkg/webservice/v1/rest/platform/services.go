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

package platform

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// ListServices handles GET /api/v1/platform/services
func (h *PlatformHandlers) ListServices(w http.ResponseWriter, r *http.Request) {
	if h.servicesManager == nil {
		h.respWriter.Error500(w, r, ErrServiceRegistryNotConfigured{})
		return
	}

	filter, err := serviceListFilterFromQuery(r.URL.RawQuery)
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}

	ctx := r.Context()
	resp, err := h.servicesManager.ListServices(ctx, filter)
	if err != nil {
		if status.Code(err) == codes.InvalidArgument {
			h.respWriter.Error400(w, r, err)
			return
		}
		h.respWriter.Error500(w, r, err)
		return
	}

	services := make([]ServiceInfoResponse, 0, len(resp.Services))
	for _, svc := range resp.Services {
		var startedAt time.Time
		var uptime string
		if svc.StartedAt != nil {
			startedAt = svc.StartedAt.AsTime()
			uptime = time.Since(startedAt).String()
		}

		svcInfo := ServiceInfoResponse{
			Name:       svc.Name,
			Status:     serviceStatusToString(svc.Status),
			StartedAt:  startedAt,
			Uptime:     uptime,
			StartCount: parseUint64FromMetadata(svc.Metadata, "start_count"),
			StopCount:  parseUint64FromMetadata(svc.Metadata, "stop_count"),
			LastError:  svc.Metadata["last_error"],
		}
		services = append(services, svcInfo)
	}

	h.respWriter.Success200(w, r, ServicesListResponse{
		Services:  services,
		Count:     len(services),
		Timestamp: time.Now().Unix(),
	})
}

// GetService handles GET /api/v1/platform/services/{service}
// errServiceListFilter is a types or statuses query value that names no
// daemon service type or status, or a query string that does not parse.
type errServiceListFilter struct {
	msg string
}

// Error implements the error interface.
func (e errServiceListFilter) Error() string {
	return "list services: " + e.msg
}

// serviceListFilterFromQuery reads the types and statuses query parameters,
// each repeated or comma-separated, as the daemon's /api/v1/services route
// reads them: service names ("tpm") and lower-case status names
// ("running"). A query that does not parse, or a value that names no
// service type or status, is errServiceListFilter, so a bad filter never
// widens the list to every service (#3463).
func serviceListFilterFromQuery(rawQuery string) (*platformv1.ListServicesRequest, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errServiceListFilter{msg: "query: " + err.Error()}
	}
	req := &platformv1.ListServicesRequest{}
	for _, name := range serviceListFilterNames(query["types"]) {
		t := serviceTypeFromName(name)
		if t == platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED {
			return nil, errServiceListFilter{msg: "type " + strconv.Quote(name) + " names no daemon service type"}
		}
		req.Types = append(req.Types, t)
	}
	for _, name := range serviceListFilterNames(query["statuses"]) {
		st := serviceStatusFromName(name)
		if st == platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED {
			return nil, errServiceListFilter{msg: "status " + strconv.Quote(name) + " names no service status"}
		}
		req.Statuses = append(req.Statuses, st)
	}
	return req, nil
}

// serviceListFilterNames splits a filter's query values, each repeated or
// comma-separated, into names. An empty name is kept: it names nothing, so
// the filter refuses it.
func serviceListFilterNames(values []string) []string {
	var names []string
	for _, v := range values {
		names = append(names, strings.Split(v, ",")...)
	}
	return names
}

// serviceStatusFromName maps a lower-case status name, as
// serviceStatusToString renders it, back to its ServiceStatus; any other
// name is SERVICE_STATUS_UNSPECIFIED.
func serviceStatusFromName(name string) platformv1.ServiceStatus {
	for _, st := range []platformv1.ServiceStatus{
		platformv1.ServiceStatus_SERVICE_STATUS_STOPPED,
		platformv1.ServiceStatus_SERVICE_STATUS_STARTING,
		platformv1.ServiceStatus_SERVICE_STATUS_RUNNING,
		platformv1.ServiceStatus_SERVICE_STATUS_STOPPING,
		platformv1.ServiceStatus_SERVICE_STATUS_ERROR,
	} {
		if serviceStatusToString(st) == name {
			return st
		}
	}
	return platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED
}

func (h *PlatformHandlers) GetService(w http.ResponseWriter, r *http.Request) {
	if h.servicesManager == nil {
		h.respWriter.Error500(w, r, ErrServiceRegistryNotConfigured{})
		return
	}

	vars := mux.Vars(r)
	serviceName := vars["service"]

	// A name the daemon does not know is a missing service, as the
	// daemon's REST, MCP and QUIC routes answer it (404/NotFound), and the
	// manager is not asked (#3463).
	svcType := serviceTypeFromName(serviceName)
	if svcType == platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED {
		h.respWriter.Error404(w, r, ErrServiceNotFound{ServiceName: serviceName})
		return
	}

	ctx := r.Context()
	resp, err := h.servicesManager.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{
		Service: svcType,
	})
	if err != nil {
		// The manager refusing the service type itself (an enum value it
		// does not serve) is the caller's error, as its InvalidArgument
		// says on every other transport (#3429).
		if status.Code(err) == codes.InvalidArgument {
			h.respWriter.Error400(w, r, errUnknownServiceName{name: serviceName})
			return
		}
		h.respWriter.Error404(w, r, ErrServiceNotFound{ServiceName: serviceName})
		return
	}

	svc := resp.Service
	var startedAt time.Time
	var uptime string
	if svc.StartedAt != nil {
		startedAt = svc.StartedAt.AsTime()
		uptime = time.Since(startedAt).String()
	}

	svcInfo := ServiceInfoResponse{
		Name:       svc.Name,
		Status:     serviceStatusToString(svc.Status),
		StartedAt:  startedAt,
		Uptime:     uptime,
		StartCount: parseUint64FromMetadata(svc.Metadata, "start_count"),
		StopCount:  parseUint64FromMetadata(svc.Metadata, "stop_count"),
		LastError:  svc.Metadata["last_error"],
	}

	h.respWriter.Success200(w, r, svcInfo)
}

// errUnknownServiceName is a {service} whose service type the manager
// refuses as InvalidArgument.
type errUnknownServiceName struct {
	name string
}

// Error implements the error interface.
func (e errUnknownServiceName) Error() string {
	return "service " + e.name + " names no daemon service type"
}

// serviceStatusToString converts a protobuf ServiceStatus to string
func serviceStatusToString(status platformv1.ServiceStatus) string {
	switch status {
	case platformv1.ServiceStatus_SERVICE_STATUS_STOPPED:
		return "stopped"
	case platformv1.ServiceStatus_SERVICE_STATUS_STARTING:
		return "starting"
	case platformv1.ServiceStatus_SERVICE_STATUS_RUNNING:
		return "running"
	case platformv1.ServiceStatus_SERVICE_STATUS_STOPPING:
		return "stopping"
	case platformv1.ServiceStatus_SERVICE_STATUS_ERROR:
		return "error"
	default:
		return "unknown"
	}
}

// serviceTypeFromName converts a service name to protobuf ServiceType
func serviceTypeFromName(name string) platformv1.ServiceType {
	switch name {
	case "tpm":
		return platformv1.ServiceType_SERVICE_TYPE_TPM
	case "sdn":
		return platformv1.ServiceType_SERVICE_TYPE_SDN
	case "compute":
		return platformv1.ServiceType_SERVICE_TYPE_COMPUTE
	case "dns":
		return platformv1.ServiceType_SERVICE_TYPE_DNS
	case "acme":
		return platformv1.ServiceType_SERVICE_TYPE_ACME
	case "webservice":
		return platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE
	case "attestation":
		return platformv1.ServiceType_SERVICE_TYPE_ATTESTATION
	default:
		return platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED
	}
}

// parseUint64FromMetadata parses a uint64 from service metadata
func parseUint64FromMetadata(metadata map[string]string, key string) uint64 {
	if metadata == nil {
		return 0
	}
	val, ok := metadata[key]
	if !ok {
		return 0
	}
	var result uint64
	for _, c := range val {
		if c >= '0' && c <= '9' {
			result = result*10 + uint64(c-'0')
		} else {
			return 0
		}
	}
	return result
}
