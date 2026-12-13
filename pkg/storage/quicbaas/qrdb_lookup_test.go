//go:build codec_json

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

	dnsdao "github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

var (
	_ datastore.InvitationDAO = (*QRDBInvitationDAO)(nil)
	_ dnsdao.ZoneDAO          = (*QRDBZoneDAO)(nil)
)

func newTestQRDBInvitationDAO(t *testing.T) (*QRDBInvitationDAO, *countingKVStore) {
	t.Helper()
	store := newCountingKVStore()
	dao, err := NewQRDBInvitationDAO(store)
	if err != nil {
		t.Fatalf("NewQRDBInvitationDAO: %v", err)
	}
	return dao, store
}

func saveInvitations(t *testing.T, dao *QRDBInvitationDAO, invs ...*entities.Invitation) {
	t.Helper()
	for _, inv := range invs {
		if err := dao.Save(context.Background(), inv); err != nil {
			t.Fatalf("Save invitation %d: %v", inv.ID, err)
		}
	}
}

func testInvitations() []*entities.Invitation {
	return []*entities.Invitation{
		{ID: 1, Token: "tok-a", TenantID: "t1", Email: "a@example.com", Status: entities.InvitationStatusPending},
		{ID: 2, Token: "tok-b", TenantID: "t1", Email: "b@example.com", Status: entities.InvitationStatusAccepted},
		{ID: 3, Token: "tok-c", TenantID: "t2", Email: "c@example.com", Status: entities.InvitationStatusPending},
	}
}

func TestQRDBInvitationDAO_StoresAtQRDBKeys(t *testing.T) {
	dao, store := newTestQRDBInvitationDAO(t)
	saveInvitations(t, dao, testInvitations()...)
	for _, key := range []string{"Invitation/1", "Invitation/2", "Invitation/3"} {
		if _, ok := store.data[key]; !ok {
			t.Fatalf("expected qrdb key %s, have %d keys", key, len(store.data))
		}
	}
	if store.lists != 0 {
		t.Fatalf("store.List called %d times; the qrdb DAO must not list-scan", store.lists)
	}
}

func TestQRDBInvitationDAO_GetByToken_OnDataStore(t *testing.T) {
	ctx := context.Background()
	// The lookups are the qrdb DAO's index queries: they run on the real store.
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	saveInvitations(t, dao, testInvitations()...)

	got, err := dao.GetByToken(ctx, "tok-b")
	if err != nil || got.ID != 2 {
		t.Fatalf("GetByToken(tok-b) = %+v, %v; want ID 2", got, err)
	}
	_, err = dao.GetByToken(ctx, "tok-missing")
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) || nf.IndexField != "Token" || nf.EntityType != entityTypeInvitation {
		t.Fatalf("GetByToken(missing) err = %v, want ErrNotFoundByIndex on Token", err)
	}
}

func TestQRDBInvitationDAO_GetByEmail_OnDataStore(t *testing.T) {
	ctx := context.Background()
	// The lookups are the qrdb DAO's index queries: they run on the real store.
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	saveInvitations(t, dao, testInvitations()...)

	got, err := dao.GetByEmail(ctx, "t2", "c@example.com")
	if err != nil || got.ID != 3 {
		t.Fatalf("GetByEmail(t2, c) = %+v, %v; want ID 3", got, err)
	}
	// Another tenant's invitation to the address is never returned.
	_, err = dao.GetByEmail(ctx, "t1", "c@example.com")
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) || nf.IndexField != "Email" {
		t.Fatalf("GetByEmail(t1, c) err = %v, want ErrNotFoundByIndex on Email", err)
	}
	_, err = dao.GetByEmail(ctx, "t1", "nobody@example.com")
	if !errors.As(err, &nf) || nf.IndexField != "Email" {
		t.Fatalf("GetByEmail(missing) err = %v, want ErrNotFoundByIndex on Email", err)
	}
}

func TestQRDBInvitationDAO_GetByTenant_OnDataStore(t *testing.T) {
	ctx := context.Background()
	// The lookups are the qrdb DAO's index queries: they run on the real store.
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	saveInvitations(t, dao, testInvitations()...)

	all, err := dao.GetByTenant(ctx, "t1")
	if err != nil || len(all) != 2 {
		t.Fatalf("GetByTenant(t1) = %d invitations, %v; want 2", len(all), err)
	}
	pending, err := dao.GetPendingByTenant(ctx, "t1")
	if err != nil || len(pending) != 1 || pending[0].ID != 1 {
		t.Fatalf("GetPendingByTenant(t1) = %+v, %v; want only ID 1", pending, err)
	}
	none, err := dao.GetByTenant(ctx, "t-none")
	if err != nil || len(none) != 0 {
		t.Fatalf("GetByTenant(t-none) = %d, %v; want 0, nil", len(none), err)
	}
}

func TestQRDBZoneDAO_GetByName_OnDataStore(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	dao, err := NewQRDBZoneDAO(store)
	if err != nil {
		t.Fatalf("NewQRDBZoneDAO: %v", err)
	}
	for i, name := range []string{"example.com.", "example.org."} {
		if err := dao.Save(ctx, &dnsentities.Zone{ID: uint64(i + 1), Name: name}); err != nil {
			t.Fatalf("Save zone %s: %v", name, err)
		}
	}
	if _, ok := store.data["Zone/2"]; !ok {
		t.Fatalf("expected qrdb key Zone/2, have %d keys", len(store.data))
	}
	got, err := dao.GetByName(ctx, "example.org.")
	if err != nil || got.ID != 2 {
		t.Fatalf("GetByName(example.org.) = %+v, %v; want ID 2", got, err)
	}
	_, err = dao.GetByName(ctx, "missing.test.")
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) || nf.IndexField != "Name" || nf.EntityType != entityTypeZone {
		t.Fatalf("GetByName(missing) err = %v, want ErrNotFoundByIndex on Name", err)
	}
}

func TestNewQRDBLookupDAOs_RefuseNilStore(t *testing.T) {
	if _, err := NewQRDBInvitationDAO(nil); err == nil {
		t.Fatal("NewQRDBInvitationDAO(nil) accepted, want error")
	}
	if _, err := NewQRDBZoneDAO(nil); err == nil {
		t.Fatal("NewQRDBZoneDAO(nil) accepted, want error")
	}
}
