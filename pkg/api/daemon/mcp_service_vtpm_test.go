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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// =============================================================================
// VTPMCreate Tests
// =============================================================================

func TestMCPServiceProvider_VTPMCreate_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockVTPMService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		VTPMService: mockSvc,
	})

	result, err := provider.VTPMCreate(ctx, "test-vtpm", "rsa", false, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Error("expected non-nil result")
	}
}

func TestMCPServiceProvider_VTPMCreate_RejectsUndocumentedAlgorithm(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		VTPMService: newMCPMockVTPMService(),
	})

	for _, algorithm := range []string{"RSA2048", "ECDSA"} {
		_, err := provider.VTPMCreate(ctx, "test-vtpm", algorithm, false, nil)
		var invalid vtpm.ErrInvalidEKAlgorithm
		if !errors.As(err, &invalid) {
			t.Errorf("VTPMCreate(%q): err = %v, want vtpm.ErrInvalidEKAlgorithm", algorithm, err)
		}
		_, err = provider.VTPMCreateTemplate(ctx, "tpl", "desc", algorithm, false)
		if !errors.As(err, &invalid) {
			t.Errorf("VTPMCreateTemplate(%q): err = %v, want vtpm.ErrInvalidEKAlgorithm", algorithm, err)
		}
	}
}

func TestMCPServiceProvider_VTPMCreate_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	_, err := provider.VTPMCreate(ctx, "test", "RSA", false, nil)
	if err == nil {
		t.Error("expected error for nil service")
	}
	if _, ok := err.(ErrServiceNotAvailable); !ok {
		t.Errorf("expected ErrServiceNotAvailable, got %T", err)
	}
}

// =============================================================================
// VTPMList Tests
// =============================================================================

func TestMCPServiceProvider_VTPMList_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockVTPMService()

	// Create some bundles first using the mock service
	_, _ = mockSvc.CreateBundle(ctx, &vtpm.CreateBundleOptions{Hostname: "bundle1"})
	_, _ = mockSvc.CreateBundle(ctx, &vtpm.CreateBundleOptions{Hostname: "bundle2"})

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		VTPMService: mockSvc,
	})

	result, err := provider.VTPMList(ctx, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 2 {
		t.Errorf("expected 2 bundles, got %d", len(result))
	}
}

func TestMCPServiceProvider_VTPMList_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	_, err := provider.VTPMList(ctx, nil)
	if err == nil {
		t.Error("expected error for nil service")
	}
	if _, ok := err.(ErrServiceNotAvailable); !ok {
		t.Errorf("expected ErrServiceNotAvailable, got %T", err)
	}
}

func TestMCPServiceProvider_VTPMList_EmptyList(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockVTPMService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		VTPMService: mockSvc,
	})

	result, err := provider.VTPMList(ctx, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected 0 bundles, got %d", len(result))
	}
}
