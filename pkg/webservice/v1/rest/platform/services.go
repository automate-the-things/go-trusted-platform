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

	ctx := r.Context()
	resp, err := h.servicesManager.ListServices(ctx, &platformv1.ListServicesRequest{})
	if err != nil {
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
func (h *PlatformHandlers) GetService(w http.ResponseWriter, r *http.Request) {
	if h.servicesManager == nil {
		h.respWriter.Error500(w, r, ErrServiceRegistryNotConfigured{})
		return
	}

	vars := mux.Vars(r)
	serviceName := vars["service"]

	ctx := r.Context()
	svcType := serviceTypeFromName(serviceName)
	resp, err := h.servicesManager.GetServiceStatus(ctx, &platformv1.GetServiceStatusRequest{
		Service: svcType,
	})
	if err != nil {
		// A name that is no service type is the caller's error, as the
		// daemon's InvalidArgument says on every other transport (#3429).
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

// errUnknownServiceName is a {service} that names no daemon service type.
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
