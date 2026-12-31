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
	"context"
	"log/slog"
	"testing"
)

// =============================================================================
// SDNListFlows Tests
// =============================================================================

func TestMCPServiceProvider_SDNListFlows_NilServiceTableDriven(t *testing.T) {
	testCases := []struct {
		name           string
		bridgeName     string
		expectedErrSvc string
	}{
		{
			name:           "nil_sdn_service_with_valid_bridge",
			bridgeName:     "br0",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_empty_bridge",
			bridgeName:     "",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_special_chars",
			bridgeName:     "bridge-with-dashes",
			expectedErrSvc: "sdn",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
				SDNService: nil,
				Logger:     slog.Default(),
			})

			result, err := provider.SDNListFlows(ctx, tc.bridgeName)
			if err == nil {
				t.Fatal("expected error for nil SDN service")
			}
			if result != nil {
				t.Error("expected nil result for nil SDN service")
			}

			svcErr, ok := err.(ErrServiceNotAvailable)
			if !ok {
				t.Fatalf("expected ErrServiceNotAvailable, got %T: %v", err, err)
			}
			if svcErr.Service != tc.expectedErrSvc {
				t.Errorf("expected service=%q, got %q", tc.expectedErrSvc, svcErr.Service)
			}
		})
	}
}

// =============================================================================
// SDNAddFlow Tests
// =============================================================================

func TestMCPServiceProvider_SDNAddFlow_NilServiceTableDriven(t *testing.T) {
	testCases := []struct {
		name           string
		bridgeName     string
		flow           map[string]interface{}
		expectedErrSvc string
	}{
		{
			name:           "nil_sdn_service_with_valid_params",
			bridgeName:     "br0",
			flow:           map[string]interface{}{"priority": 100},
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_empty_flow",
			bridgeName:     "br0",
			flow:           map[string]interface{}{},
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_nil_flow",
			bridgeName:     "br0",
			flow:           nil,
			expectedErrSvc: "sdn",
		},
		{
			name:       "nil_sdn_service_with_complex_flow",
			bridgeName: "test-bridge",
			flow: map[string]interface{}{
				"priority":     200,
				"match":        map[string]interface{}{"in_port": "1"},
				"actions":      []interface{}{map[string]interface{}{"type": "FLOW_ACTION_OUTPUT", "port": "2"}},
				"table":        "FLOW_TABLE_0",
				"idle_timeout": 300,
			},
			expectedErrSvc: "sdn",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
				SDNService: nil,
				Logger:     slog.Default(),
			})

			_, err := provider.SDNAddFlow(ctx, tc.bridgeName, tc.flow)
			if err == nil {
				t.Fatal("expected error for nil SDN service")
			}

			svcErr, ok := err.(ErrServiceNotAvailable)
			if !ok {
				t.Fatalf("expected ErrServiceNotAvailable, got %T: %v", err, err)
			}
			if svcErr.Service != tc.expectedErrSvc {
				t.Errorf("expected service=%q, got %q", tc.expectedErrSvc, svcErr.Service)
			}
		})
	}
}

// =============================================================================
// SDNDeleteFlow Tests
// =============================================================================

func TestMCPServiceProvider_SDNDeleteFlow_NilServiceTableDriven(t *testing.T) {
	testCases := []struct {
		name           string
		bridgeName     string
		flowID         string
		expectedErrSvc string
	}{
		{
			name:           "nil_sdn_service_with_valid_params",
			bridgeName:     "br0",
			flowID:         "flow-1",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_empty_bridge",
			bridgeName:     "",
			flowID:         "flow-1",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_empty_flow_id",
			bridgeName:     "br0",
			flowID:         "",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_numeric_flow_id",
			bridgeName:     "br0",
			flowID:         "12345",
			expectedErrSvc: "sdn",
		},
		{
			name:           "nil_sdn_service_with_uuid_flow_id",
			bridgeName:     "test-bridge",
			flowID:         "550e8400-e29b-41d4-a716-446655440000",
			expectedErrSvc: "sdn",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
				SDNService: nil,
				Logger:     slog.Default(),
			})

			err := provider.SDNDeleteFlow(ctx, tc.bridgeName, tc.flowID)
			if err == nil {
				t.Fatal("expected error for nil SDN service")
			}

			svcErr, ok := err.(ErrServiceNotAvailable)
			if !ok {
				t.Fatalf("expected ErrServiceNotAvailable, got %T: %v", err, err)
			}
			if svcErr.Service != tc.expectedErrSvc {
				t.Errorf("expected service=%q, got %q", tc.expectedErrSvc, svcErr.Service)
			}
		})
	}
}

// =============================================================================
// SDNListFlows Tests
// =============================================================================

func TestMCPServiceProvider_SDNListFlows_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	_, err := provider.SDNListFlows(ctx, "br0")
	if err == nil {
		t.Error("expected error for nil SDN service")
	}
	if _, ok := err.(ErrServiceNotAvailable); !ok {
		t.Errorf("expected ErrServiceNotAvailable, got %T", err)
	}
}
