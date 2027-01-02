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

package daemon

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestErrDaemonNotRunning(t *testing.T) {
	tests := []struct {
		name     string
		err      ErrDaemonNotRunning
		expected string
	}{
		{
			name:     "error message",
			err:      ErrDaemonNotRunning{},
			expected: "daemon is not running",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("ErrDaemonNotRunning.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrDaemonAlreadyRunning(t *testing.T) {
	tests := []struct {
		name     string
		err      ErrDaemonAlreadyRunning
		expected string
	}{
		{
			name:     "error message",
			err:      ErrDaemonAlreadyRunning{},
			expected: "daemon is already running",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("ErrDaemonAlreadyRunning.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrServiceNotFound(t *testing.T) {
	tests := []struct {
		name        string
		serviceName string
		expected    string
	}{
		{
			name:        "tpm service",
			serviceName: "tpm",
			expected:    "service not found: tpm",
		},
		{
			name:        "unknown service",
			serviceName: "unknown",
			expected:    "service not found: unknown",
		},
		{
			name:        "empty service name",
			serviceName: "",
			expected:    "service not found: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrServiceNotFound{ServiceName: tt.serviceName}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrServiceNotFound.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrServiceAlreadyRunning(t *testing.T) {
	tests := []struct {
		name        string
		serviceName string
		expected    string
	}{
		{
			name:        "tpm service",
			serviceName: "tpm",
			expected:    "service already running: tpm",
		},
		{
			name:        "webservice",
			serviceName: "webservice",
			expected:    "service already running: webservice",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrServiceAlreadyRunning{ServiceName: tt.serviceName}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrServiceAlreadyRunning.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrServiceNotRunning(t *testing.T) {
	tests := []struct {
		name        string
		serviceName string
		expected    string
	}{
		{
			name:        "dns service",
			serviceName: "dns",
			expected:    "service is not running: dns",
		},
		{
			name:        "acme service",
			serviceName: "acme",
			expected:    "service is not running: acme",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrServiceNotRunning{ServiceName: tt.serviceName}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrServiceNotRunning.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrConfigNotFound(t *testing.T) {
	tests := []struct {
		name      string
		configKey string
		expected  string
	}{
		{
			name:      "socket config",
			configKey: "socket_path",
			expected:  "configuration not found: socket_path",
		},
		{
			name:      "timeout config",
			configKey: "shutdown_timeout",
			expected:  "configuration not found: shutdown_timeout",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrConfigNotFound{ConfigKey: tt.configKey}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrConfigNotFound.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrInvalidConfig(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "empty socket path",
			reason:   "socket path cannot be empty",
			expected: "invalid configuration: socket path cannot be empty",
		},
		{
			name:     "negative timeout",
			reason:   "shutdown timeout must be positive",
			expected: "invalid configuration: shutdown timeout must be positive",
		},
		{
			name:     "service timeout",
			reason:   "service tpm timeout must be positive",
			expected: "invalid configuration: service tpm timeout must be positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidConfig{Reason: tt.reason}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrInvalidConfig.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrProvisionFailed(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "tpm init failed",
			reason:   "TPM initialization failed",
			expected: "provisioning failed: TPM initialization failed",
		},
		{
			name:     "disk error",
			reason:   "disk I/O error",
			expected: "provisioning failed: disk I/O error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrProvisionFailed{Reason: tt.reason}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrProvisionFailed.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrShutdownFailed(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "service stop timeout",
			reason:   "service failed to stop within timeout",
			expected: "shutdown failed: service failed to stop within timeout",
		},
		{
			name:     "socket close error",
			reason:   "failed to close socket",
			expected: "shutdown failed: failed to close socket",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrShutdownFailed{Reason: tt.reason}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrShutdownFailed.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrInvalidServiceType(t *testing.T) {
	tests := []struct {
		name        string
		serviceType string
		expected    string
	}{
		{
			name:        "unknown service",
			serviceType: "unknown",
			expected:    "invalid service type: unknown",
		},
		{
			name:        "empty type",
			serviceType: "",
			expected:    "invalid service type: ",
		},
		{
			name:        "invalid type",
			serviceType: "invalid-service-123",
			expected:    "invalid service type: invalid-service-123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrInvalidServiceType{Type: tt.serviceType}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrInvalidServiceType.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrHealthRegistryNotConfigured(t *testing.T) {
	tests := []struct {
		name     string
		err      ErrHealthRegistryNotConfigured
		expected string
	}{
		{
			name:     "error message",
			err:      ErrHealthRegistryNotConfigured{},
			expected: "health registry not configured",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("ErrHealthRegistryNotConfigured.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrHealthCheckFailed(t *testing.T) {
	tests := []struct {
		name      string
		component string
		reason    string
		expected  string
	}{
		{
			name:      "database check failed",
			component: "database",
			reason:    "connection timeout",
			expected:  "health check failed for database: connection timeout",
		},
		{
			name:      "service check failed",
			component: "kms",
			reason:    "service not responding",
			expected:  "health check failed for kms: service not responding",
		},
		{
			name:      "empty component",
			component: "",
			reason:    "unknown failure",
			expected:  "health check failed for : unknown failure",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrHealthCheckFailed{Component: tt.component, Reason: tt.reason}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrHealthCheckFailed.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrDatabaseNotAvailable(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		expected string
	}{
		{
			name:     "not initialized",
			reason:   "database not initialized",
			expected: "database not available: database not initialized",
		},
		{
			name:     "connection refused",
			reason:   "connection refused",
			expected: "database not available: connection refused",
		},
		{
			name:     "empty reason",
			reason:   "",
			expected: "database not available: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrDatabaseNotAvailable{Reason: tt.reason}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrDatabaseNotAvailable.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrUnsupportedRecordType(t *testing.T) {
	tests := []struct {
		name     string
		err      ErrUnsupportedRecordType
		expected string
	}{
		{
			name:     "error message",
			err:      ErrUnsupportedRecordType{},
			expected: "unsupported DNS record type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("ErrUnsupportedRecordType.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrDNSServiceNotAvailable(t *testing.T) {
	tests := []struct {
		name     string
		err      ErrDNSServiceNotAvailable
		expected string
	}{
		{
			name:     "error message",
			err:      ErrDNSServiceNotAvailable{},
			expected: "DNS service not available",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.err.Error()
			if got != tt.expected {
				t.Errorf("ErrDNSServiceNotAvailable.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestErrServiceNotAvailable(t *testing.T) {
	tests := []struct {
		name        string
		serviceName string
		expected    string
	}{
		{
			name:        "kms service",
			serviceName: "kms",
			expected:    "service not available: kms",
		},
		{
			name:        "dns service",
			serviceName: "dns",
			expected:    "service not available: dns",
		},
		{
			name:        "empty service",
			serviceName: "",
			expected:    "service not available: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ErrServiceNotAvailable{Service: tt.serviceName}
			got := err.Error()
			if got != tt.expected {
				t.Errorf("ErrServiceNotAvailable.Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

// TestErrorClasses_GRPCStatus pins the class the MCP server encodes into its
// JSON-RPC code for the errors MCP tools return: a missing service is
// Unavailable and a malformed device ID is InvalidArgument, wrapped or not.
func TestErrorClasses_GRPCStatus(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"service not available", ErrServiceNotAvailable{Service: "device"}, codes.Unavailable},
		{"invalid device id", ErrInvalidDeviceID{ID: "abc"}, codes.InvalidArgument},
		{"wrapped service not available", fmt.Errorf("device_get: %w", ErrServiceNotAvailable{Service: "device"}), codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := status.Code(tt.err); got != tt.want {
				t.Errorf("status.Code(%v) = %s, want %s", tt.err, got, tt.want)
			}
		})
	}
}

// TestErrorClasses_UnclassifiedStaysUnknown keeps an error without a class
// out of the table, so the MCP server answers it with InternalError.
func TestErrorClasses_UnclassifiedStaysUnknown(t *testing.T) {
	if got := status.Code(ErrServiceAlreadyRunning{ServiceName: "dns"}); got != codes.Unknown {
		t.Errorf("status.Code(ErrServiceAlreadyRunning) = %s, want Unknown", got)
	}
}

func TestCoverageFinalUncoveredErrors(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("sentinel")

	tests := []struct {
		name     string
		err      error
		contains string
	}{
		// Compute adapter errors
		{"ErrNilOrchestrator", ErrNilOrchestrator{}, "orchestrator cannot be nil"},
		{"ErrLogsNotSupported", ErrLogsNotSupported{}, "container logs operation not supported"},
		{"ErrAttestNotSupported", ErrAttestNotSupported{}, "container attestation operation not supported"},
		{"ErrVerifyAttestationNotSupported", ErrVerifyAttestationNotSupported{}, "verify attestation operation not supported"},
		{"ErrEvaluatePolicyNotSupported", ErrEvaluatePolicyNotSupported{}, "evaluate policy operation not supported"},
		{"ErrPullImageNotSupported", ErrPullImageNotSupported{}, "pull image operation not supported"},
		{"ErrVerifyImageNotSupported", ErrVerifyImageNotSupported{}, "verify image operation not supported"},

		// Container errors
		{"ErrContainerServiceNotAvailable", ErrContainerServiceNotAvailable{}, "container service not available"},
		{"ErrContainerNotFound", ErrContainerNotFound{ContainerID: "c-1"}, "container not found: c-1"},
		{"ErrContainerOperationFailed", ErrContainerOperationFailed{Operation: "start", Cause: sentinel}, "container operation start failed"},
		{"ErrContainerLogsNotSupported", ErrContainerLogsNotSupported{}, "container logs not supported"},
		{"ErrContainerAttestNotSupported", ErrContainerAttestNotSupported{}, "container attestation not implemented"},
		{"ErrContainerInvalidParameter", ErrContainerInvalidParameter{Parameter: "image", Reason: "empty"}, "invalid container parameter image: empty"},

		// Authentication/Token errors
		{"ErrQuicBaaSServiceUnavailable", ErrQuicBaaSServiceUnavailable{}, "QuicBaaS service not available"},
		{"ErrTokenValidationFailed_with_cause", ErrTokenValidationFailed{Cause: sentinel}, "token validation failed: sentinel"},
		{"ErrTokenValidationFailed_nil_cause", ErrTokenValidationFailed{}, "token validation failed"},

		// Overlay/Gateway errors
		{"ErrOverlayServiceNotAvailable", ErrOverlayServiceNotAvailable{}, "overlay network service not available"},
		{"ErrGatewayServiceNotAvailable", ErrGatewayServiceNotAvailable{}, "gateway service not available"},

		// TPM errors
		{"ErrTPMInvalidSize", ErrTPMInvalidSize{Max: 64, Requested: 128}, "requested size 128 exceeds maximum 64 bytes"},

		// mTLS errors
		{"ErrMTLSNoPeerInfo", ErrMTLSNoPeerInfo{}, ""},
		{"ErrMTLSNoTLSInfo", ErrMTLSNoTLSInfo{}, ""},
		{"ErrMTLSNoCertificates", ErrMTLSNoCertificates{}, ""},

		// IAM authorizer errors
		{"ErrPEPClientNotAvailable", ErrPEPClientNotAvailable{}, ""},

		// TPM2/IDevID errors
		{"ErrInvalidCertificatePEM", ErrInvalidCertificatePEM{}, "invalid PEM-encoded certificate"},
		{"ErrTPM2ServiceNotAvailable", ErrTPM2ServiceNotAvailable{}, "TPM2 service not available"},
		{"ErrIDevIDNotFound", ErrIDevIDNotFound{}, "IDevID not found in TPM"},
		{"ErrIAKNotFound", ErrIAKNotFound{}, "IAK not found in TPM"},
		{"ErrIDevIDCertificateNotFound", ErrIDevIDCertificateNotFound{}, "IDevID certificate not installed"},
		{"ErrIAKCertificateNotFound", ErrIAKCertificateNotFound{}, "IAK certificate not installed"},
		{"ErrTPM2OperationFailed", ErrTPM2OperationFailed{Operation: "read", Cause: sentinel}, "TPM2 operation read failed"},

		// KMS errors
		{"ErrKMSOperationNotImplemented", ErrKMSOperationNotImplemented{Operation: "ImportKey"}, "KMS operation not implemented: ImportKey"},

		// Service unavailable
		{"ErrServiceUnavailable", ErrServiceUnavailable{Service: "ca"}, "service unavailable: ca"},

		// Device errors
		{"ErrDeviceOperationFailed", ErrDeviceOperationFailed{Operation: "provision", Cause: sentinel}, "device operation provision failed"},
		{"ErrDeviceProfileServiceNotAvailable", ErrDeviceProfileServiceNotAvailable{}, "device: profile service not available"},
		{"ErrDeviceProfileLookupFailed", ErrDeviceProfileLookupFailed{DeviceID: "7", Cause: sentinel}, "device profile lookup failed for device 7"},
		{"ErrAttestationFailed with cause", ErrAttestationFailed{Reason: "peer verification did not complete", Err: sentinel}, "attestation failed: peer verification did not complete: "},

		// TLS config
		{"ErrTLSConfigFailed", ErrTLSConfigFailed{Reason: "missing cert"}, "tls config failed: missing cert"},

		// Tenant DEK errors
		{"ErrTenantDEKProvision", ErrTenantDEKProvision{TenantID: "t1", Cause: sentinel}, "failed to provision DEK for tenant t1"},
		{"ErrTenantDEKDeprovision", ErrTenantDEKDeprovision{TenantID: "t2", Cause: sentinel}, "failed to deprovision DEK for tenant t2"},

		// PXE errors
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			msg := tc.err.Error()
			if tc.contains != "" && !containsStr(msg, tc.contains) {
				t.Errorf("Error() = %q, expected to contain %q", msg, tc.contains)
			}
			if msg == "" {
				t.Errorf("Error() returned empty string for %T", tc.err)
			}
		})
	}
}

func TestCoverageFinalUnwrapMethods(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("inner")

	unwrapCases := []struct {
		name  string
		err   error
		inner error
	}{
		{"ErrTokenValidationFailed", ErrTokenValidationFailed{Cause: sentinel}, sentinel},
		{"ErrTPM2OperationFailed", ErrTPM2OperationFailed{Operation: "x", Cause: sentinel}, sentinel},
		{"ErrContainerOperationFailed", ErrContainerOperationFailed{Operation: "x", Cause: sentinel}, sentinel},
		{"ErrDeviceOperationFailed", ErrDeviceOperationFailed{Operation: "x", Cause: sentinel}, sentinel},
		{"ErrDeviceProfileLookupFailed", ErrDeviceProfileLookupFailed{DeviceID: "x", Cause: sentinel}, sentinel},
		{"ErrAttestationFailed", ErrAttestationFailed{Reason: "x", Err: sentinel}, sentinel},
		{"ErrTenantDEKProvision", ErrTenantDEKProvision{TenantID: "t", Cause: sentinel}, sentinel},
		{"ErrTenantDEKDeprovision", ErrTenantDEKDeprovision{TenantID: "t", Cause: sentinel}, sentinel},
	}

	for _, tc := range unwrapCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			unwrapper, ok := tc.err.(interface{ Unwrap() error })
			if !ok {
				t.Fatalf("%T does not implement Unwrap()", tc.err)
			}
			if unwrapper.Unwrap() != tc.inner {
				t.Errorf("Unwrap() = %v, want %v", unwrapper.Unwrap(), tc.inner)
			}
		})
	}
}

func containsStr(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 || indexStr(s, substr) >= 0)
}

func indexStr(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}
