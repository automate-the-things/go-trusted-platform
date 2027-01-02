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
	"testing"
)

// =============================================================================
// DNSAddRecord Tests
// =============================================================================

func TestMCPServiceProvider_DNSAddRecord_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDNSService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DNSService: mockSvc,
	})

	err := provider.DNSAddRecord(ctx, "test.example.com", "A", "192.0.2.1", 300)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMCPServiceProvider_DNSAddRecord_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	err := provider.DNSAddRecord(ctx, "test.example.com", "A", "192.0.2.1", 300)
	if err == nil {
		t.Error("expected error for nil service")
	}
	// DNS service uses ErrDNSServiceNotAvailable instead of ErrServiceNotAvailable
	if _, ok := err.(ErrDNSServiceNotAvailable); !ok {
		t.Errorf("expected ErrDNSServiceNotAvailable, got %T", err)
	}
}

func TestMCPServiceProvider_DNSAddRecord_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDNSService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DNSService: mockSvc,
	})

	tests := []struct {
		name       string
		recordName string
		recordType string
		value      string
		ttl        int
		wantErr    bool
	}{
		{
			name:       "empty name",
			recordName: "",
			recordType: "A",
			value:      "192.0.2.1",
			ttl:        300,
			wantErr:    true,
		},
		{
			name:       "empty type",
			recordName: "test.example.com",
			recordType: "",
			value:      "192.0.2.1",
			ttl:        300,
			wantErr:    true,
		},
		{
			name:       "empty value",
			recordName: "test.example.com",
			recordType: "A",
			value:      "",
			ttl:        300,
			wantErr:    true,
		},
		{
			name:       "negative ttl",
			recordName: "test.example.com",
			recordType: "A",
			value:      "192.0.2.1",
			ttl:        -1,
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := provider.DNSAddRecord(ctx, tt.recordName, tt.recordType, tt.value, tt.ttl)
			if tt.wantErr && err == nil {
				t.Error("expected error")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// =============================================================================
// DNSDeleteRecord Tests
// =============================================================================

func TestMCPServiceProvider_DNSDeleteRecord_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDNSService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DNSService: mockSvc,
	})

	// Add a record first
	_ = mockSvc.AddRecord(ctx, "test.example.com", "A", "192.0.2.1", 300)

	err := provider.DNSDeleteRecord(ctx, "test.example.com", "A")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMCPServiceProvider_DNSDeleteRecord_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	err := provider.DNSDeleteRecord(ctx, "test.example.com", "A")
	if err == nil {
		t.Error("expected error for nil service")
	}
	// DNS service uses ErrDNSServiceNotAvailable instead of ErrServiceNotAvailable
	if _, ok := err.(ErrDNSServiceNotAvailable); !ok {
		t.Errorf("expected ErrDNSServiceNotAvailable, got %T", err)
	}
}

func TestMCPServiceProvider_DNSDeleteRecord_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDNSService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DNSService: mockSvc,
	})

	tests := []struct {
		name       string
		recordName string
		recordType string
		wantErr    bool
	}{
		{
			name:       "empty name",
			recordName: "",
			recordType: "A",
			wantErr:    true,
		},
		{
			name:       "empty type",
			recordName: "test.example.com",
			recordType: "",
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := provider.DNSDeleteRecord(ctx, tt.recordName, tt.recordType)
			if tt.wantErr && err == nil {
				t.Error("expected error")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
