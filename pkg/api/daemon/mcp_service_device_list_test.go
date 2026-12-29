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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// pagedDeviceService serves its devices one page at a time.
type pagedDeviceService struct {
	*mcpMockDeviceService
	all []*deviceentities.Device
}

func (s *pagedDeviceService) Page(_ context.Context, query datastore.PageQuery) (datastore.PageResult[*deviceentities.Device], error) {
	start := min((query.Page-1)*query.PageSize, len(s.all))
	end := min(start+query.PageSize, len(s.all))
	return datastore.PageResult[*deviceentities.Device]{
		Entities: s.all[start:end],
		Page:     query.Page,
		PageSize: query.PageSize,
		Total:    len(s.all),
		HasMore:  end < len(s.all),
	}, nil
}

// TestMCPServiceProvider_DeviceListIsCompleteAndFiltered verifies that the
// device list goes past the first page and applies the status filter.
func TestMCPServiceProvider_DeviceListIsCompleteAndFiltered(t *testing.T) {
	const total, revoked = 150, 3
	svc := &pagedDeviceService{mcpMockDeviceService: newMCPMockDeviceService()}
	for i := range total {
		state := deviceentities.DeviceStateRegistered
		if i >= total-revoked {
			state = deviceentities.DeviceStateRevoked
		}
		svc.all = append(svc.all, &deviceentities.Device{ID: uint64(i + 1), State: state})
	}
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{DeviceService: svc})
	ctx := context.Background()

	devices, err := provider.DeviceList(ctx, nil)
	if err != nil {
		t.Fatalf("DeviceList: %v", err)
	}
	if len(devices) != total {
		t.Errorf("listed %d devices, want %d", len(devices), total)
	}

	devices, err = provider.DeviceList(ctx, map[string]string{"status": "revoked"})
	if err != nil {
		t.Fatalf("DeviceList by status: %v", err)
	}
	if len(devices) != revoked {
		t.Errorf("listed %d revoked devices, want %d", len(devices), revoked)
	}

	_, err = provider.DeviceList(ctx, map[string]string{"device_type": "sensor"})
	if got := status.Code(err); got != codes.InvalidArgument {
		t.Errorf("filter by type: code = %v, want %v", got, codes.InvalidArgument)
	}
}
