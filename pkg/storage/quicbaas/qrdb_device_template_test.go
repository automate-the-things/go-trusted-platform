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

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// templateQRDBDAO builds a QRDBDeviceTemplateDAO over the index-serving test
// store and returns the store's scan counter with it.
func templateQRDBDAO(t *testing.T) (*QRDBDeviceTemplateDAO, scanCounter) {
	t.Helper()
	store := newIndexServingStore()
	dao, err := NewQRDBDeviceTemplateDAO(store)
	if err != nil {
		t.Fatalf("new qrdb device template dao: %v", err)
	}
	return dao, store.(scanCounter)
}

// Two tenants may each have a template of the same name, and FindByName
// returns each tenant its own, without a full scan.
func TestQRDBDeviceTemplateDAO_SameNameInTwoTenants(t *testing.T) {
	ctx := context.Background()
	dao, store := templateQRDBDAO(t)
	for _, tpl := range []*entities.DeviceTemplate{
		{ID: 91, TenantID: "tenant-a", Name: "edge"},
		{ID: 92, TenantID: "tenant-b", Name: "edge"},
	} {
		if err := dao.Save(ctx, tpl); err != nil {
			t.Fatalf("save template %d: %v", tpl.ID, err)
		}
	}

	before := store.scanCount()
	for tenant, want := range map[string]uint64{"tenant-a": 91, "tenant-b": 92} {
		got, err := dao.FindByName(ctx, tenant, "edge")
		if err != nil || got.ID != want {
			t.Fatalf("FindByName(%s, edge) = %v, %v; want template %d", tenant, got, err, want)
		}
	}
	_, err := dao.FindByName(ctx, "tenant-c", "edge")
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) || nf.EntityType != entityTypeDeviceTemplate {
		t.Fatalf("FindByName in a tenant without the template = %v, want ErrNotFoundByIndex", err)
	}
	assertNoScan(t, store, before, "FindByName")
}

// A tenant can save several templates of one name: each keeps its own record,
// and FindByName answers the one with the lowest ID.
func TestQRDBDeviceTemplateDAO_DuplicateNameInTenantAllowed(t *testing.T) {
	ctx := context.Background()
	dao, _ := templateQRDBDAO(t)
	// IDs 9 and 10: key order ("10" < "9") is not ID order.
	for _, tpl := range []*entities.DeviceTemplate{
		{ID: 10, TenantID: "tenant-a", Name: "core", Description: "second"},
		{ID: 9, TenantID: "tenant-a", Name: "core", Description: "first"},
	} {
		if err := dao.Save(ctx, tpl); err != nil {
			t.Fatalf("Save of template %d named core: %v; docs/device/api.md allows duplicate names", tpl.ID, err)
		}
	}
	for id, want := range map[uint64]string{9: "first", 10: "second"} {
		got, err := dao.Get(ctx, id)
		if err != nil || got.Name != "core" || got.Description != want {
			t.Fatalf("Get(%d) = %v, %v; want template core %q", id, got, err, want)
		}
	}
	if n, err := dao.Count(ctx); err != nil || n != 2 {
		t.Fatalf("Count = %d, %v; want 2", n, err)
	}
	got, err := dao.FindByName(ctx, "tenant-a", "core")
	if err != nil || got.ID != 9 {
		t.Fatalf("FindByName(core) = %v, %v; want template 9, the lowest ID, as DeviceTemplateDAO answers", got, err)
	}
}

// Save of a nil template is an error, not a panic, and stores nothing.
func TestQRDBDeviceTemplateDAO_SaveNilRefused(t *testing.T) {
	ctx := context.Background()
	dao, _ := templateQRDBDAO(t)
	if err := dao.Save(ctx, nil); err == nil {
		t.Fatal("Save(nil) = nil, want an error")
	}
	if n, err := dao.Count(ctx); err != nil || n != 0 {
		t.Fatalf("Count after Save(nil) = %d, %v; want 0", n, err)
	}
}
