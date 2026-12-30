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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// templateRefused reports whether err refuses the caller itself, as opposed
// to answering for a template.
func templateRefused(err error) bool {
	var forbidden wsdevice.ErrTemplateTenantForbidden
	var caller wsdevice.ErrTemplateCallerRefused
	return errors.As(err, &forbidden) || errors.As(err, &caller)
}

// deviceTemplateStatusError is the gRPC status of a template service failure:
// PermissionDenied for a refused caller, and deviceStatusError's class for
// everything else.
func deviceTemplateStatusError(err error) error {
	if templateRefused(err) {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return deviceStatusError(err)
}

// classifyTemplateErr gives a template service failure the class
// deviceTemplateStatusError answers it with and keeps its cause chain.
func classifyTemplateErr(err error) error {
	if templateRefused(err) {
		return deviceToolError{class: codes.PermissionDenied, cause: err}
	}
	return classifyDeviceErr(err)
}

// deviceTemplates is the template service behind the device_template_* tools
// and profile_create_from_template, held to the caller's tenant.
func (p *MCPServiceProvider) deviceTemplates() device.DeviceTemplateService {
	return tenantDeviceTemplates(p.deviceTemplateService, p.eabSystemTenantID())
}
