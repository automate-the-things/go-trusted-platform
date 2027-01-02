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

package daemon

import (
	"context"
	"errors"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
)

// tenantDeviceTemplates holds templates to the tenant of the caller each
// transport verified. systemTenantID is the tenant the local operator acts in
// and the owner of a template stored without a tenant; when it is empty, the
// operator is refused and such a template is nobody's. A service that is
// already held to the caller's tenant is returned as it is, and a missing
// service stays missing.
func tenantDeviceTemplates(templates device.DeviceTemplateService, systemTenantID string) device.DeviceTemplateService {
	return wsdevice.NewTenantTemplateService(templates, systemTenantID, deviceTemplateCaller(systemTenantID))
}

// tenantDeviceProfiles holds profiles as tenantDeviceTemplates holds
// templates.
func tenantDeviceProfiles(profiles device.DeviceProfileService, systemTenantID string) device.DeviceProfileService {
	return wsdevice.NewTenantProfileService(profiles, systemTenantID, deviceTemplateCaller(systemTenantID))
}

// deviceTemplateCaller resolves the tenant a template request acts in: the
// tenant a verified caller is bound to, or the system tenant for the local
// operator admitUnboundCaller admits.
func deviceTemplateCaller(systemTenantID string) wsdevice.TemplateCaller {
	return func(ctx context.Context) (string, error) {
		if caller, bound := callerTenant(ctx); bound {
			return caller, nil
		}
		if err := admitUnboundCaller(ctx); err != nil {
			return "", err
		}
		return systemTenantID, nil
	}
}

// templateErrorClass is the class of the errors only a service held to its
// caller's tenant returns, by type: PermissionDenied for a refusal of the
// caller itself, AlreadyExists for an ID the caller cannot use, and for a store
// that did not answer the class of its fault, which is never NotFound. It is
// false for every other error.
func templateErrorClass(err error) (codes.Code, bool) {
	var read wsdevice.ErrTenantRecordRead
	if errors.As(err, &read) {
		switch class := errclass.Code(read.Cause); class {
		case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
			return class, true
		default:
			return codes.Internal, true
		}
	}
	switch httpStatus, _ := wsdevice.TenantErrorStatus(err); httpStatus {
	case http.StatusForbidden:
		return codes.PermissionDenied, true
	case http.StatusConflict:
		return codes.AlreadyExists, true
	default:
		return codes.OK, false
	}
}

// deviceTemplateStatusError is the gRPC status of a template service failure:
// templateErrorClass where it knows the error, and deviceStatusError's class
// for everything else.
func deviceTemplateStatusError(err error) error {
	if class, ok := templateErrorClass(err); ok {
		return status.Error(class, err.Error())
	}
	return deviceStatusError(err)
}

// classifyTemplateErr gives a template service failure the class
// deviceTemplateStatusError answers it with and keeps its cause chain.
func classifyTemplateErr(err error) error {
	if class, ok := templateErrorClass(err); ok {
		return deviceToolError{class: class, cause: err}
	}
	return classifyDeviceErr(err)
}

// deviceTemplates is the template service behind the device_template_* tools
// and profile_create_from_template, held to the caller's tenant.
func (p *MCPServiceProvider) deviceTemplates() device.DeviceTemplateService {
	return tenantDeviceTemplates(p.deviceTemplateService, p.eabSystemTenantID())
}
