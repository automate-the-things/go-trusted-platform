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
	"reflect"
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// migrationTenant is one tenant's object-store factory and its qrdb target.
type migrationTenant struct {
	objects *Factory
	qrdb    *QRDBFactory
	store   *guardedQRDBStore
}

// newMigrationTenant returns a tenant whose objects live in storage
// under tenantID and whose entities go to a qrdb store of its
// own, as row 1 (#2412) gives each tenant its own database.
func newMigrationTenant(t *testing.T, storage *mockObjectStorage, tenantID string) *migrationTenant {
	t.Helper()
	objects, err := NewTenantFactory(storage, tenantID)
	if err != nil {
		t.Fatalf("NewTenantFactory(%s): %v", tenantID, err)
	}
	store := newGuardedQRDBStore()
	q, err := NewQRDBFactory(store.asStore(), objects)
	if err != nil {
		t.Fatalf("NewQRDBFactory(%s): %v", tenantID, err)
	}
	if _, err := q.CertificateDAO(); err != nil {
		t.Skipf("qrdb DAO codec not built in (run with the Makefile tags): %v", err)
	}
	return &migrationTenant{objects: objects, qrdb: q, store: store}
}

// seedMigrationObjects stores one account with an order and an
// authorization, and one certificate, as objects; base keeps tenants'
// values apart.
func seedMigrationObjects(t *testing.T, f trustedca.ACMEStorageFactory, base uint64) {
	t.Helper()
	ctx := context.Background()
	acct := &trustedca.ACMEAccountEntity{ID: base + 1, Key: "jwk", Status: "valid", Contact: []string{"mailto:a@example.com"}}
	order := &trustedca.ACMEOrderEntity{ID: base + 2, Status: "pending", Finalize: "https://ca/finalize"}
	authz := &trustedca.ACMEAuthorizationEntity{ID: base + 3, Status: "pending", Expires: "2027-01-01T00:00:00Z", AccountID: base + 1}
	cert := &trustedca.ACMECertificateEntity{ID: base + 4}

	accounts, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	orders, err := f.OrderDAO(acct.ID)
	if err != nil {
		t.Fatalf("OrderDAO: %v", err)
	}
	authzs, err := f.AuthorizationDAO(acct.ID)
	if err != nil {
		t.Fatalf("AuthorizationDAO: %v", err)
	}
	certs, err := f.CertificateDAO()
	if err != nil {
		t.Fatalf("CertificateDAO: %v", err)
	}
	if err := accounts.Save(ctx, acct); err != nil {
		t.Fatalf("seed account: %v", err)
	}
	if err := orders.Save(ctx, order); err != nil {
		t.Fatalf("seed order: %v", err)
	}
	if err := authzs.Save(ctx, authz); err != nil {
		t.Fatalf("seed authorization: %v", err)
	}
	if err := certs.Save(ctx, cert); err != nil {
		t.Fatalf("seed certificate: %v", err)
	}
}

// assertMigrated reads every seeded object back from the object store and
// from qrdb and requires equal fields.
func assertMigrated(t *testing.T, tn *migrationTenant, base uint64) {
	t.Helper()
	ctx := context.Background()
	acctID := base + 1

	srcA, _ := tn.objects.AccountDAO()
	dstA, _ := tn.qrdb.AccountDAO()
	assertSameEntity(t, "account", srcA, dstA, acctID)

	srcO, _ := tn.objects.OrderDAO(acctID)
	dstO, _ := tn.qrdb.OrderDAO(acctID)
	assertSameEntity(t, "order", srcO, dstO, base+2)

	srcZ, _ := tn.objects.AuthorizationDAO(acctID)
	dstZ, _ := tn.qrdb.AuthorizationDAO(acctID)
	assertSameEntity(t, "authorization", srcZ, dstZ, base+3)

	srcC, _ := tn.objects.CertificateDAO()
	dstC, _ := tn.qrdb.CertificateDAO()
	assertSameEntity(t, "certificate", srcC, dstC, base+4)

	if n, err := dstA.Count(ctx); err != nil || n != 1 {
		t.Fatalf("qrdb accounts = %d (%v), want 1", n, err)
	}
	if n, err := dstC.Count(ctx); err != nil || n != 1 {
		t.Fatalf("qrdb certificates = %d (%v), want 1", n, err)
	}
}

func assertSameEntity[E trustedca.DAOEntity](t *testing.T, kind string, src, dst trustedca.GenericDAO[E], id uint64) {
	t.Helper()
	ctx := context.Background()
	want, err := src.Get(ctx, id)
	if err != nil {
		t.Fatalf("object %s %d: %v", kind, id, err)
	}
	got, err := dst.Get(ctx, id)
	if err != nil {
		t.Fatalf("qrdb %s %d: %v", kind, id, err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("qrdb %s %d = %+v, want %+v", kind, id, got, want)
	}
}

func TestMigrateObjectsToQRDB_TwoTenantsIdempotent(t *testing.T) {
	// mockObjectStorage ignores TenantID; the object service keeps each
	// tenant's objects apart, so each tenant gets a store of its own here.
	a := newMigrationTenant(t, newMockObjectStorage(), "tenant-a")
	b := newMigrationTenant(t, newMockObjectStorage(), "tenant-b")
	seedMigrationObjects(t, a.objects, 100)
	seedMigrationObjects(t, b.objects, 200)
	ctx := context.Background()

	for _, tn := range []*migrationTenant{a, b} {
		got, err := MigrateObjectsToQRDB(ctx, tn.objects, tn.qrdb)
		if err != nil {
			t.Fatalf("MigrateObjectsToQRDB: %v", err)
		}
		want := MigrationResult{Accounts: 1, Orders: 1, Authorizations: 1, Certificates: 1}
		if got != want {
			t.Fatalf("first run = %+v, want %+v", got, want)
		}
	}
	assertMigrated(t, a, 100)
	assertMigrated(t, b, 200)

	// Tenant A's database holds none of tenant B's entities.
	accts, _ := a.qrdb.AccountDAO()
	if _, err := accts.Get(ctx, 201); err == nil {
		t.Fatal("tenant A's qrdb returned tenant B's account")
	}

	// A second run copies nothing and writes nothing.
	before := a.store.putIfAbsentCalls
	again, err := MigrateObjectsToQRDB(ctx, a.objects, a.qrdb)
	if err != nil {
		t.Fatalf("second MigrateObjectsToQRDB: %v", err)
	}
	if again != (MigrationResult{Skipped: 4}) {
		t.Fatalf("second run = %+v, want 4 skipped and nothing copied", again)
	}
	if a.store.putIfAbsentCalls != before+4 {
		t.Fatalf("second run made %d guarded writes, want 4 refused ones", a.store.putIfAbsentCalls-before)
	}
	assertMigrated(t, a, 100)
}

func TestMigrateObjectsToQRDB_KeepsExistingEntity(t *testing.T) {
	storage := newMockObjectStorage()
	tn := newMigrationTenant(t, storage, "tenant-a")
	seedMigrationObjects(t, tn.objects, 0)
	ctx := context.Background()

	// An account already written to qrdb (by the live service after the
	// switch) is newer than its object and must not be overwritten.
	dst, _ := tn.qrdb.AccountDAO()
	if err := dst.Save(ctx, &trustedca.ACMEAccountEntity{ID: 1, Key: "jwk", Status: "deactivated"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := MigrateObjectsToQRDB(ctx, tn.objects, tn.qrdb)
	if err != nil {
		t.Fatalf("MigrateObjectsToQRDB: %v", err)
	}
	if got.Accounts != 0 || got.Skipped != 1 || got.Orders != 1 {
		t.Fatalf("run = %+v, want the account skipped and its order copied", got)
	}
	acct, err := dst.Get(ctx, 1)
	if err != nil || acct.Status != "deactivated" {
		t.Fatalf("account after migration = %+v (%v), want the qrdb record kept", acct, err)
	}
}

func TestMigrateObjectsToQRDB_RefusesNil(t *testing.T) {
	if _, err := MigrateObjectsToQRDB(context.Background(), nil, nil); err == nil {
		t.Fatal("nil factories accepted")
	}
}
