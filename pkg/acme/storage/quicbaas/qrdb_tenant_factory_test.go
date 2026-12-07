// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under:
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
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

var _ trustedca.ACMETenantAwareFactory = (*QRDBTenantAwareFactory)(nil)

// newTestQRDBTenantFactory gives each tenant its own guarded store, the way
// row 1's per-tenant database does, and records which tenants were opened.
func newTestQRDBTenantFactory(t *testing.T) (*QRDBTenantAwareFactory, map[string]*guardedQRDBStore, *[]string) {
	t.Helper()
	objects, err := NewTenantAwareFactory(newMockObjectStorage())
	if err != nil {
		t.Fatalf("NewTenantAwareFactory: %v", err)
	}
	stores := map[string]*guardedQRDBStore{}
	var opened []string
	open := func(tenantID string) (quicbaassdk.QRDBKVStore, error) {
		opened = append(opened, tenantID)
		s, ok := stores[tenantID]
		if !ok {
			s = newGuardedQRDBStore()
			stores[tenantID] = s
		}
		return s.asStore(), nil
	}
	f, err := NewQRDBTenantAwareFactory(newGuardedQRDBStore().asStore(), objects, open)
	if err != nil {
		t.Fatalf("NewQRDBTenantAwareFactory: %v", err)
	}
	if _, err := f.CertificateDAO(); err != nil {
		t.Skipf("qrdb DAO codec not built in (run with the Makefile tags): %v", err)
	}
	return f, stores, &opened
}

// TestQRDBTenantAwareFactory_MigrateTenant copies each tenant's objects from
// the tenant-scoped object-store layout into that tenant's own database, and
// a second run copies nothing.
func TestQRDBTenantAwareFactory_MigrateTenant(t *testing.T) {
	f, _, _ := newTestQRDBTenantFactory(t)
	ctx := context.Background()

	for tenantID, base := range map[string]uint64{"tenant-a": 100, "tenant-b": 200} {
		objects, err := f.objects.ForTenant(tenantID)
		if err != nil {
			t.Fatalf("objects.ForTenant(%s): %v", tenantID, err)
		}
		seedMigrationObjects(t, objects, base)
	}

	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		got, err := f.MigrateTenant(ctx, tenantID)
		if err != nil {
			t.Fatalf("MigrateTenant(%s): %v", tenantID, err)
		}
		want := MigrationResult{Accounts: 1, Orders: 1, Authorizations: 1, Certificates: 1}
		if got != want {
			t.Fatalf("MigrateTenant(%s) = %+v, want %+v", tenantID, got, want)
		}
	}

	a, err := f.ForTenant("tenant-a")
	if err != nil {
		t.Fatalf("ForTenant(tenant-a): %v", err)
	}
	accts, _ := a.AccountDAO()
	if got, err := accts.Get(ctx, 101); err != nil || got.Key != "jwk" {
		t.Fatalf("tenant A account 101 = %+v (%v), want the migrated account", got, err)
	}
	if _, err := accts.Get(ctx, 201); err == nil {
		t.Fatal("tenant A's database returned tenant B's account")
	}
	orders, _ := a.OrderDAO(101)
	if got, err := orders.Get(ctx, 102); err != nil || got.Finalize != "https://ca/finalize" {
		t.Fatalf("tenant A order 102 = %+v (%v), want the migrated order", got, err)
	}

	again, err := f.MigrateTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("second MigrateTenant: %v", err)
	}
	if again != (MigrationResult{Skipped: 4}) {
		t.Fatalf("second run = %+v, want 4 skipped and nothing copied", again)
	}
}

func TestQRDBTenantAwareFactory_MigrateTenantRefusesEmptyID(t *testing.T) {
	f, _, _ := newTestQRDBTenantFactory(t)
	if _, err := f.MigrateTenant(context.Background(), ""); !errors.As(err, new(InvalidTenantIDError)) {
		t.Fatalf("MigrateTenant(\"\") = %v, want InvalidTenantIDError", err)
	}
}

func TestQRDBTenantAwareFactory_TenantsDoNotSeeEachOther(t *testing.T) {
	f, stores, opened := newTestQRDBTenantFactory(t)
	ctx := context.Background()

	a, err := f.ForTenant("tenant-a")
	if err != nil {
		t.Fatalf("ForTenant(a): %v", err)
	}
	b, err := f.ForTenant("tenant-b")
	if err != nil {
		t.Fatalf("ForTenant(b): %v", err)
	}
	if len(*opened) != 2 || (*opened)[0] != "tenant-a" || (*opened)[1] != "tenant-b" {
		t.Fatalf("opened = %v, want [tenant-a tenant-b]", *opened)
	}

	aAccounts, err := a.AccountDAO()
	if err != nil {
		t.Fatalf("a AccountDAO: %v", err)
	}
	if err := creatorOf(t, aAccounts).Create(ctx, &trustedca.ACMEAccountEntity{ID: 11, Key: "jwk-a"}); err != nil {
		t.Fatalf("a Create: %v", err)
	}
	aOrders, err := a.OrderDAO(11)
	if err != nil {
		t.Fatalf("a OrderDAO: %v", err)
	}
	if err := creatorOf(t, aOrders).Create(ctx, &trustedca.ACMEOrderEntity{ID: 3, Status: "pending"}); err != nil {
		t.Fatalf("a order Create: %v", err)
	}
	if len(stores["tenant-a"].data) == 0 || len(stores["tenant-b"].data) != 0 {
		t.Fatalf("tenant-a store has %d keys, tenant-b %d; want writes only in tenant-a's database",
			len(stores["tenant-a"].data), len(stores["tenant-b"].data))
	}

	bAccounts, err := b.AccountDAO()
	if err != nil {
		t.Fatalf("b AccountDAO: %v", err)
	}
	if _, err := bAccounts.Get(ctx, 11); !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("b Get(11) err = %v, want not found", err)
	}
	page, err := bAccounts.Page(ctx, trustedca.DAOPageQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("b Page: %v", err)
	}
	if len(page.Entities) != 0 || page.Total != 0 {
		t.Fatalf("b paged %d accounts (total %d), want none", len(page.Entities), page.Total)
	}
	bOrders, err := b.OrderDAO(11)
	if err != nil {
		t.Fatalf("b OrderDAO: %v", err)
	}
	if _, err := bOrders.Get(ctx, 3); !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("b order Get(3) err = %v, want not found", err)
	}
	// The same thumbprint is free in another tenant's database.
	if err := creatorOf(t, bAccounts).Create(ctx, &trustedca.ACMEAccountEntity{ID: 11, Key: "jwk-a"}); err != nil {
		t.Fatalf("b Create of tenant-a's account key: %v", err)
	}
}

func TestQRDBTenantAwareFactory_NoncesOnQRDBEABStaysOnObjects(t *testing.T) {
	f, _, _ := newTestQRDBTenantFactory(t)
	a, err := f.ForTenant("tenant-a")
	if err != nil {
		t.Fatalf("ForTenant: %v", err)
	}
	nonces, err := a.NonceDAO()
	if err != nil || nonces == nil {
		t.Fatalf("NonceDAO = %v, %v", nonces, err)
	}
	if _, ok := nonces.(*genericDAO[*trustedca.ACMENonceEntity]); ok {
		t.Fatal("NonceDAO is the object-store DAO, want qrdb")
	}
	eab, err := a.ExternalAccountBindingDAO()
	if err != nil || eab == nil {
		t.Fatalf("ExternalAccountBindingDAO = %v, %v", eab, err)
	}
	if _, ok := eab.(*genericDAO[*trustedca.ACMEExternalAccountBinding]); !ok {
		t.Fatalf("ExternalAccountBindingDAO is %T, want the object-store DAO", eab)
	}
	if f.GetTenantID() != "" {
		t.Fatalf("root GetTenantID = %q, want empty", f.GetTenantID())
	}
	if _, err := f.TenantDAO(); err != nil {
		t.Fatalf("TenantDAO: %v", err)
	}
}

func TestQRDBTenantAwareFactory_Refusals(t *testing.T) {
	f, _, opened := newTestQRDBTenantFactory(t)
	if _, err := f.ForTenant(""); !errors.As(err, new(InvalidTenantIDError)) {
		t.Fatalf("empty tenant err = %v, want InvalidTenantIDError", err)
	}
	if len(*opened) != 0 {
		t.Fatalf("an empty tenant ID opened a database: %v", *opened)
	}

	objects, err := NewTenantAwareFactory(newMockObjectStorage())
	if err != nil {
		t.Fatalf("NewTenantAwareFactory: %v", err)
	}
	root := newGuardedQRDBStore().asStore()
	boom := errors.New("tenant database unavailable")
	failing, err := NewQRDBTenantAwareFactory(root, objects,
		func(string) (quicbaassdk.QRDBKVStore, error) { return nil, boom })
	if err != nil {
		t.Fatalf("NewQRDBTenantAwareFactory: %v", err)
	}
	if _, err := failing.ForTenant("tenant-a"); !errors.Is(err, boom) {
		t.Fatalf("open failure err = %v, want it wrapped", err)
	}
	unguarded, err := NewQRDBTenantAwareFactory(root, objects,
		func(string) (quicbaassdk.QRDBKVStore, error) { return newFakeQRDBStore().asStore(), nil })
	if err != nil {
		t.Fatalf("NewQRDBTenantAwareFactory: %v", err)
	}
	if _, err := unguarded.ForTenant("tenant-a"); !errors.Is(err, ErrGuardedCreateUnavailable) {
		t.Fatalf("unguarded tenant store err = %v, want ErrGuardedCreateUnavailable", err)
	}

	open := func(string) (quicbaassdk.QRDBKVStore, error) { return root, nil }
	if _, err := NewQRDBTenantAwareFactory(root, nil, open); !errors.As(err, new(NilStorageError)) {
		t.Fatalf("nil objects err = %v, want NilStorageError", err)
	}
	if _, err := NewQRDBTenantAwareFactory(root, objects, nil); !errors.As(err, new(NilStorageError)) {
		t.Fatalf("nil opener err = %v, want NilStorageError", err)
	}
	if _, err := NewQRDBTenantAwareFactory(nil, objects, open); !errors.As(err, new(NilStorageError)) {
		t.Fatalf("nil root store err = %v, want NilStorageError", err)
	}
}
