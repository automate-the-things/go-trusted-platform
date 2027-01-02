// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestCoverageFinalServiceTypeFromName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		expected platformv1.ServiceType
	}{
		{"tpm", platformv1.ServiceType_SERVICE_TYPE_TPM},
		{"sdn", platformv1.ServiceType_SERVICE_TYPE_SDN},
		{"compute", platformv1.ServiceType_SERVICE_TYPE_COMPUTE},
		{"dns", platformv1.ServiceType_SERVICE_TYPE_DNS},
		{"acme", platformv1.ServiceType_SERVICE_TYPE_ACME},
		{"webservice", platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE},
		{"attestation", platformv1.ServiceType_SERVICE_TYPE_ATTESTATION},
		{"unknown", platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := serviceTypeFromName(tc.name)
			if got != tc.expected {
				t.Errorf("serviceTypeFromName(%q) = %v, want %v", tc.name, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalServiceNameFromType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    platformv1.ServiceType
		expected string
	}{
		{platformv1.ServiceType_SERVICE_TYPE_TPM, "tpm"},
		{platformv1.ServiceType_SERVICE_TYPE_SDN, "sdn"},
		{platformv1.ServiceType_SERVICE_TYPE_COMPUTE, "compute"},
		{platformv1.ServiceType_SERVICE_TYPE_DNS, "dns"},
		{platformv1.ServiceType_SERVICE_TYPE_ACME, "acme"},
		{platformv1.ServiceType_SERVICE_TYPE_WEBSERVICE, "webservice"},
		{platformv1.ServiceType_SERVICE_TYPE_ATTESTATION, "attestation"},
		{platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED, "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.expected, func(t *testing.T) {
			t.Parallel()
			got := serviceNameFromType(tc.input)
			if got != tc.expected {
				t.Errorf("serviceNameFromType(%v) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalHealthStatusFromServiceStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    platformv1.ServiceStatus
		expected platformv1.HealthStatus
	}{
		{platformv1.ServiceStatus_SERVICE_STATUS_RUNNING, platformv1.HealthStatus_HEALTH_STATUS_HEALTHY},
		{platformv1.ServiceStatus_SERVICE_STATUS_ERROR, platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY},
		{platformv1.ServiceStatus_SERVICE_STATUS_STARTING, platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
		{platformv1.ServiceStatus_SERVICE_STATUS_STOPPING, platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
		{platformv1.ServiceStatus_SERVICE_STATUS_STOPPED, platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
	}

	for _, tc := range tests {
		t.Run(tc.input.String(), func(t *testing.T) {
			t.Parallel()
			got := healthStatusFromServiceStatus(tc.input)
			if got != tc.expected {
				t.Errorf("healthStatusFromServiceStatus(%v) = %v, want %v", tc.input, got, tc.expected)
			}
		})
	}
}

func TestCoverageFinalHealthStatusFromHealthStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    health.HealthStatus
		expected platformv1.HealthStatus
	}{
		{health.StatusHealthy, platformv1.HealthStatus_HEALTH_STATUS_HEALTHY},
		{health.StatusDegraded, platformv1.HealthStatus_HEALTH_STATUS_DEGRADED},
		{health.StatusUnhealthy, platformv1.HealthStatus_HEALTH_STATUS_UNHEALTHY},
		{health.StatusUnknown, platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
		{"other", platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED},
	}

	for _, tc := range tests {
		t.Run(string(tc.input), func(t *testing.T) {
			t.Parallel()
			got := healthStatusFromHealthStatus(tc.input)
			if got != tc.expected {
				t.Errorf("healthStatusFromHealthStatus(%q) = %v, want %v", tc.input, got, tc.expected)
			}
		})
	}
}
