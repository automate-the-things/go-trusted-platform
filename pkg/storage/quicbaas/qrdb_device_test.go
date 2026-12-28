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

package quicbaas

import (
	"context"
	"errors"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// deviceQRDBDAO builds a QRDBDeviceDAO over the index-serving test store and
// returns the store's scan counter with it.
func deviceQRDBDAO(t *testing.T) (*QRDBDeviceDAO, scanCounter) {
	t.Helper()
	store := newIndexServingStore()
	dao, err := NewQRDBDeviceDAO(store)
	if err != nil {
		t.Fatalf("new qrdb device dao: %v", err)
	}
	return dao, store.(scanCounter)
}

// deviceQRDBSave saves a device or fails the test.
func deviceQRDBSave(t *testing.T, dao *QRDBDeviceDAO, d *entities.Device) {
	t.Helper()
	if err := dao.Save(context.Background(), d); err != nil {
		t.Fatalf("save device %d: %v", d.ID, err)
	}
}

// deviceQRDBIsNotFound reports whether err is the device not-found error on
// the given index field.
func deviceQRDBIsNotFound(err error, field string) bool {
	var nf ErrNotFoundByIndex
	return errors.As(err, &nf) && nf.EntityType == entityTypeDevice && nf.IndexField == field
}

// assertNoScan fails the test when the store was scanned since before.
func assertNoScan(t *testing.T, store scanCounter, before int, what string) {
	t.Helper()
	if got := store.scanCount(); got != before {
		t.Fatalf("%s made %d full scans, want none", what, got-before)
	}
}

func TestQRDBDeviceDAO_FindBySerial(t *testing.T) {
	ctx := context.Background()
	dao, store := deviceQRDBDAO(t)
	deviceQRDBSave(t, dao, &entities.Device{ID: 11, TenantID: "tenant-a", Serial: "SN-11"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 12, TenantID: "tenant-a", Serial: "SN-12"})

	before := store.scanCount()
	got, err := dao.FindBySerial(ctx, "SN-12")
	if err != nil || got.ID != 12 {
		t.Fatalf("FindBySerial(SN-12) = %v, %v; want device 12", got, err)
	}
	if _, err := dao.FindBySerial(ctx, "SN-99"); !deviceQRDBIsNotFound(err, "Serial") {
		t.Fatalf("FindBySerial(missing) = %v, want ErrNotFoundByIndex", err)
	}
	if _, err := dao.FindBySerial(ctx, ""); !deviceQRDBIsNotFound(err, "Serial") {
		t.Fatalf("FindBySerial(empty) = %v, want ErrNotFoundByIndex", err)
	}
	assertNoScan(t, store, before, "FindBySerial")
}

func TestQRDBDeviceDAO_FindByHostname_CaseInsensitive(t *testing.T) {
	ctx := context.Background()
	dao, store := deviceQRDBDAO(t)
	deviceQRDBSave(t, dao, &entities.Device{ID: 21, TenantID: "tenant-a", Serial: "SN-21", Hostname: "node-21.example.com"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 22, TenantID: "tenant-a", Serial: "SN-22"})

	before := store.scanCount()
	got, err := dao.FindByHostname(ctx, "NODE-21.Example.COM")
	if err != nil || got.ID != 21 {
		t.Fatalf("FindByHostname in another case = %v, %v; want device 21", got, err)
	}
	if _, err := dao.FindByHostname(ctx, "node-99.example.com"); !deviceQRDBIsNotFound(err, "Hostname") {
		t.Fatalf("FindByHostname(missing) = %v, want ErrNotFoundByIndex", err)
	}
	if _, err := dao.FindByHostname(ctx, ""); !deviceQRDBIsNotFound(err, "Hostname") {
		t.Fatalf("FindByHostname(empty) = %v, want ErrNotFoundByIndex", err)
	}
	assertNoScan(t, store, before, "FindByHostname")
}

func TestQRDBDeviceDAO_GetByModel(t *testing.T) {
	ctx := context.Background()
	dao, store := deviceQRDBDAO(t)
	deviceQRDBSave(t, dao, &entities.Device{ID: 31, TenantID: "tenant-a", Model: "r650"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 32, TenantID: "tenant-b", Model: "r650"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 33, TenantID: "tenant-a", Model: "r750"})

	before := store.scanCount()
	got, err := dao.GetByModel(ctx, "r650")
	if err != nil {
		t.Fatalf("GetByModel: %v", err)
	}
	ids := map[uint64]bool{}
	for _, d := range got {
		ids[d.ID] = true
	}
	if len(got) != 2 || !ids[31] || !ids[32] {
		t.Fatalf("GetByModel(r650) = %v, want devices 31 and 32", ids)
	}
	if got, err := dao.GetByModel(ctx, "r999"); err != nil || len(got) != 0 {
		t.Fatalf("GetByModel(missing) = %v, %v; want an empty result and no error, as DeviceDAO answers", got, err)
	}
	assertNoScan(t, store, before, "GetByModel")
	deviceQRDBSave(t, dao, &entities.Device{ID: 34, TenantID: "tenant-a"})
	got, err = dao.GetByModel(ctx, "")
	if err != nil || len(got) != 1 || got[0].ID != 34 {
		t.Fatalf("GetByModel(empty) = %v, %v; want device 34, the one without a model, as DeviceDAO answers", got, err)
	}
}

// A serial is unique across all tenants.
func TestQRDBDeviceDAO_DuplicateSerialRefused(t *testing.T) {
	ctx := context.Background()
	dao, _ := deviceQRDBDAO(t)
	deviceQRDBSave(t, dao, &entities.Device{ID: 41, TenantID: "tenant-a", Serial: "SN-41"})

	if err := dao.Save(ctx, &entities.Device{ID: 42, TenantID: "tenant-b", Serial: "SN-41"}); err == nil {
		t.Fatal("Save of a duplicate serial in another tenant succeeded")
	}
	got, err := dao.FindBySerial(ctx, "SN-41")
	if err != nil || got.ID != 41 {
		t.Fatalf("FindBySerial after the refused duplicate = %v, %v; want device 41", got, err)
	}
}

// The serial index is sparse: devices without a serial do not clash.
func TestQRDBDeviceDAO_EmptySerialsDoNotClash(t *testing.T) {
	ctx := context.Background()
	dao, _ := deviceQRDBDAO(t)
	deviceQRDBSave(t, dao, &entities.Device{ID: 51, TenantID: "tenant-a"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 52, TenantID: "tenant-a"})
	deviceQRDBSave(t, dao, &entities.Device{ID: 53, TenantID: "tenant-b"})

	n, err := dao.Count(ctx)
	if err != nil || n != 3 {
		t.Fatalf("Count = %d, %v; want 3", n, err)
	}
}

// ListByTenant pages one tenant's devices in a stable order: walking every
// page twice yields the same sequence, each device once, and no other
// tenant's device.
func TestQRDBDeviceDAO_ListByTenant_StableOrder(t *testing.T) {
	ctx := context.Background()
	dao, store := deviceQRDBDAO(t)
	want := []uint64{601, 602, 603, 604, 605}
	for _, id := range want {
		deviceQRDBSave(t, dao, &entities.Device{ID: id, TenantID: "tenant-a"})
	}
	deviceQRDBSave(t, dao, &entities.Device{ID: 606, TenantID: "tenant-b"})

	walk := func() []uint64 {
		var ids []uint64
		for page := 1; ; page++ {
			res, err := dao.ListByTenant(ctx, "tenant-a", quicbaassdk.QRDBPageQuery{Page: page, PageSize: 2})
			if err != nil {
				t.Fatalf("ListByTenant page %d: %v", page, err)
			}
			for _, d := range res.Entities {
				ids = append(ids, d.ID)
			}
			if !res.HasMore {
				return ids
			}
			if page > len(want) {
				t.Fatalf("ListByTenant did not end after %d pages", page)
			}
		}
	}

	before := store.scanCount()
	first := walk()
	second := walk()
	assertNoScan(t, store, before, "ListByTenant")
	if len(first) != len(want) {
		t.Fatalf("ListByTenant(tenant-a) = %v, want %v", first, want)
	}
	for i := range want {
		if first[i] != want[i] || second[i] != first[i] {
			t.Fatalf("ListByTenant order: first walk %v, second %v, want %v", first, second, want)
		}
	}
}
