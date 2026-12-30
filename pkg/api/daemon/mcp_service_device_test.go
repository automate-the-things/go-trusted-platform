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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// =============================================================================
// DeviceRegister Tests
// =============================================================================

func TestMCPServiceProvider_DeviceRegister_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	_, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "device1", Serial: "server"})
	if err == nil {
		t.Error("expected error for nil service")
	}
	if _, ok := err.(ErrServiceNotAvailable); !ok {
		t.Errorf("expected ErrServiceNotAvailable, got %T", err)
	}
}

func TestMCPServiceProvider_DeviceRegister_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDeviceService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: mockSvc,
	})

	result, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "device1", Serial: "server"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Error("expected non-nil result")
	}
}

// TestMCPServiceProvider_DeviceRegister_AssignsAnID is the #525
// regression on the MCP transport. The provider built a Device with no
// ID and called Save, which requires one, so the MCP create verb was
// refused exactly as gRPC, Unix and QUIC were. The assertion is on the
// assigned ID, not merely a nil-free result, because a result that
// carries a zero ID cannot be read back.
func TestMCPServiceProvider_DeviceRegister_AssignsAnID(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDeviceService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: mockSvc,
	})

	result, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "model-525", Serial: "SN-525"})
	if err != nil {
		t.Fatalf("DeviceRegister returned an error: %v", err)
	}
	dev, ok := result.(*deviceentities.Device)
	if !ok {
		t.Fatalf("expected a *entities.Device, got %T", result)
	}
	if dev.ID == 0 {
		t.Fatal("DeviceRegister returned a device with no ID; it cannot be read back")
	}

	// Readable afterwards under the assigned ID.
	got, err := provider.DeviceGet(ctx, itoa(dev.ID))
	if err != nil {
		t.Fatalf("DeviceGet on the created device failed: %v", err)
	}
	if got == nil {
		t.Fatal("DeviceGet returned no device")
	}
}

// TestMCPServiceProvider_DeviceRegister_SaveErrorSurfaces is the failure
// case: a storage refusal must reach the caller rather than being
// reported as a successful registration.
func TestMCPServiceProvider_DeviceRegister_SaveErrorSurfaces(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: &failingDeviceCreateService{mcpMockDeviceService: newMCPMockDeviceService()},
	})

	if _, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "model-525", Serial: "SN-525"}); err == nil {
		t.Fatal("expected the storage failure to surface from DeviceRegister")
	}
}

// TestMCPServiceProvider_DeviceRegister_MapsEveryField is the #533
// regression: device_register once stored its name argument as the model
// and its device_type argument as the serial, so a device registered with
// a serial could not be found by it. Every request field must land on the
// stored device under its own name.
func TestMCPServiceProvider_DeviceRegister_MapsEveryField(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: newMCPMockDeviceService(),
	})

	req := &mcp.DeviceRegisterRequest{
		Serial:     "SN-533",
		Model:      "model-533",
		EKCert:     "ek-pem",
		AttestPub:  "ak-pub",
		AttestCert: "ak-cert",
		SigningPub: "signing-pub",
		HashAlgoID: 11,
	}
	result, err := provider.DeviceRegister(ctx, req)
	if err != nil {
		t.Fatalf("DeviceRegister: %v", err)
	}

	found, err := provider.DeviceFindBySerial(ctx, "SN-533")
	if err != nil {
		t.Fatalf("DeviceFindBySerial after register: %v", err)
	}
	dev, ok := found.(*deviceentities.Device)
	if !ok {
		t.Fatalf("expected *deviceentities.Device, got %T", found)
	}
	if dev != result {
		t.Error("find_by_serial returned a different device than the one registered")
	}

	if dev.Serial != req.Serial || dev.Model != req.Model || dev.EKCert != req.EKCert ||
		dev.AttestPub != req.AttestPub || dev.AttestCert != req.AttestCert ||
		dev.SigningPub != req.SigningPub || dev.HashAlgoId != req.HashAlgoID {
		t.Errorf("stored device = %+v, want the fields of request %+v", *dev, *req)
	}
}

func TestMCPServiceProvider_DeviceRegister_SerialRequired(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: newMCPMockDeviceService(),
	})

	for name, req := range map[string]*mcp.DeviceRegisterRequest{
		"nil request":  nil,
		"empty serial": {Model: "model-only"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := provider.DeviceRegister(ctx, req)
			var missing ErrMissingRequiredField
			if !errors.As(err, &missing) || missing.Field != "serial" {
				t.Fatalf("error = %v, want ErrMissingRequiredField{serial}", err)
			}
		})
	}
}

func TestMCPServiceProvider_DeviceFindBySerial_Errors(t *testing.T) {
	ctx := context.Background()

	t.Run("no device service", func(t *testing.T) {
		provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})
		_, err := provider.DeviceFindBySerial(ctx, "SN-533")
		var notAvailable ErrServiceNotAvailable
		if !errors.As(err, &notAvailable) {
			t.Fatalf("error = %v, want ErrServiceNotAvailable", err)
		}
	})

	t.Run("unknown serial", func(t *testing.T) {
		provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
			DeviceService: newMCPMockDeviceService(),
		})
		_, err := provider.DeviceFindBySerial(ctx, "SN-missing")
		if status.Code(err) != codes.NotFound {
			t.Fatalf("error = %v, want NotFound", err)
		}
	})
}

// failingDeviceCreateService fails only the create verb so the error
// path is exercised without disturbing the other operations.
type failingDeviceCreateService struct {
	*mcpMockDeviceService
}

func (f *failingDeviceCreateService) Create(context.Context, *deviceentities.Device) error {
	return errors.New("storage write failed")
}

// =============================================================================
// DeviceGet Tests
// =============================================================================

func TestMCPServiceProvider_DeviceGet_Success(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDeviceService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: mockSvc,
	})

	// Register a device first
	if _, err := provider.DeviceRegister(ctx, &mcp.DeviceRegisterRequest{Model: "device1", Serial: "server"}); err != nil {
		t.Fatalf("register device: %v", err)
	}

	result, err := provider.DeviceGet(ctx, "1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Error("expected non-nil result")
	}
}

func TestMCPServiceProvider_DeviceGet_NilServiceReturnsError(t *testing.T) {
	ctx := context.Background()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{})

	_, err := provider.DeviceGet(ctx, "1")
	if err == nil {
		t.Error("expected error for nil service")
	}
	if _, ok := err.(ErrServiceNotAvailable); !ok {
		t.Errorf("expected ErrServiceNotAvailable, got %T", err)
	}
}

func TestMCPServiceProvider_DeviceGet_InvalidID(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDeviceService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: mockSvc,
	})

	_, err := provider.DeviceGet(ctx, "invalid")
	if err == nil {
		t.Error("expected error for invalid ID")
	}
}

func TestMCPServiceProvider_DeviceGet_NotFound(t *testing.T) {
	ctx := context.Background()
	mockSvc := newMCPMockDeviceService()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService: mockSvc,
	})

	_, err := provider.DeviceGet(ctx, "999")
	if err == nil {
		t.Error("expected error for non-existent device")
	}
}
