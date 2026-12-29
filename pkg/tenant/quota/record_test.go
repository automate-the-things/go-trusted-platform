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

package quota

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestRecord_RoundTripKeepsEveryField(t *testing.T) {
	at := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	want := &Record{
		TenantID: "tenant-a",
		Revision: 7,
		Limits: &TenantQuotas{
			TenantID:  "tenant-a",
			Compute:   ComputeQuota{MaxVMs: 1, MaxContainers: 2, MaxVCPUs: 3, MaxMemoryMB: 4},
			Network:   NetworkQuota{MaxBridges: 5, MaxPorts: 6, MaxBandwidthMbps: 7},
			Storage:   StorageQuota{MaxDiskGB: 8, MaxVolumes: 9, MaxSnapshots: 10},
			UpdatedAt: at,
		},
		MaxVolumesGB: 11,
		Usage: &TenantUsage{
			TenantID: "tenant-a", VMs: 12, Containers: 13, VCPUs: 14, MemoryMB: 15,
			DiskGB: 16, Bridges: 17, Ports: 18, BandwidthMbps: 19, Volumes: 20,
			Snapshots: 21, Timestamp: at,
		},
	}

	data, err := want.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := UnmarshalRecord("tenant-a", data)
	if err != nil {
		t.Fatalf("UnmarshalRecord: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record read back = %+v, want %+v", got, want)
	}
}

func TestUnmarshalRecord_RefusesAnotherTenantsRecord(t *testing.T) {
	data, err := (&Record{TenantID: "tenant-a"}).Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	record, err := UnmarshalRecord("tenant-b", data)
	var invalid ErrInvalidRecord
	if !errors.As(err, &invalid) || invalid.TenantID != "tenant-b" {
		t.Errorf("error = %v, want ErrInvalidRecord for tenant-b", err)
	}
	if record != nil {
		t.Errorf("record = %+v, want none", record)
	}
}

func TestUnmarshalRecord_RefusesBrokenBytes(t *testing.T) {
	_, err := UnmarshalRecord("tenant-a", []byte("{"))
	var invalid ErrInvalidRecord
	if !errors.As(err, &invalid) || invalid.Unwrap() == nil {
		t.Errorf("error = %v, want ErrInvalidRecord with its cause", err)
	}
}

func TestRecord_ReservationsRoundTrip(t *testing.T) {
	at := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	want := &Record{TenantID: "tenant-a", Reservations: []*Reservation{{
		ID: "r-1", TenantID: "tenant-a", Resource: ResourceVCPUs, Amount: 4,
		CreatedAt: at, ExpiresAt: at.Add(time.Minute), Committed: true,
		Purpose: Purpose{Kind: "vm", ID: "vm-1"},
	}}}
	data, err := want.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := UnmarshalRecord("tenant-a", data)
	if err != nil {
		t.Fatalf("UnmarshalRecord: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record read back = %+v, want %+v", got, want)
	}
}

func TestUnmarshalRecord_WithoutReservations(t *testing.T) {
	stored := `{"tenant_id":"tenant-a","revision":3,"max_volumes_gb":5,"usage":{"tenant_id":"tenant-a","vms":2}}`
	record, err := UnmarshalRecord("tenant-a", []byte(stored))
	if err != nil {
		t.Fatalf("UnmarshalRecord: %v", err)
	}
	if record.Usage.VMs != 2 || record.reserved(ResourceVMs) != 0 || len(record.Reservations) != 0 {
		t.Errorf("record = %+v, want 2 VMs in use and nothing reserved", record)
	}
}

func TestRetryUpdate_ContextEndsTheWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0
	err := RetryUpdate(ctx, "tenant-a", func() (bool, error) {
		attempts++
		cancel()
		return false, nil
	})
	var failed ErrStoreFailed
	if !errors.As(err, &failed) || !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want ErrStoreFailed with context.Canceled", err)
	}
	if attempts > 2 {
		t.Errorf("%d attempts after the context ended", attempts)
	}
}
