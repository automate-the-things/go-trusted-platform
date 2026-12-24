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
	"strings"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// startRealQRDBStore starts an embedded factory and returns its qrdb data
// store, stopped at test cleanup.
func startRealQRDBStore(t *testing.T) quicbaassdk.QRDBKVStore {
	t.Helper()
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("new factory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("start factory: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = f.Stop(stopCtx)
	})
	store, err := f.sdkClient.Client().DataStore()
	if err != nil {
		t.Fatalf("data store: %v", err)
	}
	return store
}

// zoneQRDBDAO builds a QRDBZoneDAO over a store that serves secondary
// indexes, or fails the test. The store is newIndexServingStore, the
// in-package double in qrdb_index_store_test.go, which answers index lookups
// by scanning the stored values at query time, so the acceptance tests below exercise the DAO's index contract without the pinned embedded
// store, which serves none (see TestQRDBZoneDAO_PinnedStoreRefusesIndexes).
func zoneQRDBDAO(t *testing.T) *QRDBZoneDAO {
	t.Helper()
	dao, err := NewQRDBZoneDAO(newIndexServingStore())
	if err != nil {
		t.Fatalf("new qrdb zone dao: %v", err)
	}
	return dao
}

// The pinned embedded store (go-quicbaas DataStore) serves no secondary
// indexes, so the factory does not serve the zone DAO there. This tripwire
// fails once the pinned SDK serves them, so the switch is flipped with the
// bump.
func TestQRDBZoneDAO_PinnedStoreRefusesIndexes(t *testing.T) {
	if zoneQRDBIndexesServed {
		t.Fatal("zoneQRDBIndexesServed is true: remove this tripwire")
	}
	_, err := NewQRDBZoneDAO(startRealQRDBStore(t))
	if err == nil || !strings.Contains(err.Error(), "IndexServicer must not be nil") {
		t.Fatalf("NewQRDBZoneDAO on the pinned store = %v, want the IndexServicer refusal; "+
			"the pinned SDK now serves indexes: set zoneQRDBIndexesServed to true in "+
			"factory.go with this SDK bump and remove this tripwire", err)
	}
}

// zoneQRDBSave saves a zone with the given ID, name and tenant.
func zoneQRDBSave(t *testing.T, dao *QRDBZoneDAO, id uint64, name, tenant string) *entities.Zone {
	t.Helper()
	zone := &entities.Zone{ID: id, Name: name, TenantID: tenant, TTL: 300}
	if err := dao.Save(context.Background(), zone); err != nil {
		t.Fatalf("save zone %q: %v", name, err)
	}
	return zone
}

// zoneQRDBIsNotFound reports whether err is the by-name not-found error.
func zoneQRDBIsNotFound(err error) bool {
	var nf ErrNotFoundByIndex
	return errors.As(err, &nf) && nf.EntityType == entityTypeZone && nf.IndexField == "Name"
}

// A zone saved through the DAO is found by name in any case, and a name with
// no zone reports ErrNotFoundByIndex.
func TestQRDBZoneDAO_GetByName_CaseInsensitive(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t)
	zoneQRDBSave(t, dao, 4201, "case.example.com.", "tenant-a")

	got, err := dao.GetByName(ctx, "CASE.Example.COM.")
	if err != nil {
		t.Fatalf("GetByName in another case: %v", err)
	}
	if got.ID != 4201 {
		t.Fatalf("GetByName ID = %d, want 4201", got.ID)
	}

	if _, err := dao.GetByName(ctx, "missing.example.com."); !zoneQRDBIsNotFound(err) {
		t.Fatalf("GetByName of a missing zone = %v, want ErrNotFoundByIndex", err)
	}
}

// ForEach calls back with every zone, and stops when told to.
func TestQRDBZoneDAO_ForEach(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t)
	zoneQRDBSave(t, dao, 4251, "a.example.com.", "tenant-a")
	zoneQRDBSave(t, dao, 4252, "b.example.com.", "tenant-b")

	stopErr := errors.New("callback failed")
	for name, tc := range map[string]struct {
		answer, want error
		seen         int
	}{
		"all":   {nil, nil, 2},
		"stop":  {datastore.ErrStopIteration, nil, 1},
		"error": {stopErr, stopErr, 1},
	} {
		seen := 0
		err := dao.ForEach(ctx, func(*entities.Zone) error { seen++; return tc.answer })
		if !errors.Is(err, tc.want) || seen != tc.seen {
			t.Fatalf("%s: ForEach = %v after %d zones, want %v after %d", name, err, seen, tc.want, tc.seen)
		}
	}
}

// Zone names are unique across the platform: another tenant, or the same name
// in another case, cannot save a second zone with the name.
func TestQRDBZoneDAO_Save_RefusesDuplicateNameAcrossTenants(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t)
	zoneQRDBSave(t, dao, 4301, "unique.example.com.", "tenant-a")

	dup := &entities.Zone{ID: 4302, Name: "unique.example.com.", TenantID: "tenant-b", TTL: 300}
	if err := dao.Save(ctx, dup); err == nil {
		t.Fatalf("Save of a duplicate name in another tenant succeeded")
	}
	dupCase := &entities.Zone{ID: 4303, Name: "UNIQUE.example.com.", TenantID: "tenant-a", TTL: 300}
	if err := dao.Save(ctx, dupCase); err == nil {
		t.Fatalf("Save of a duplicate name in another case succeeded")
	}

	got, err := dao.GetByName(ctx, "unique.example.com.")
	if err != nil {
		t.Fatalf("GetByName after refused duplicates: %v", err)
	}
	if got.ID != 4301 || got.TenantID != "tenant-a" {
		t.Fatalf("GetByName = ID %d tenant %q, want 4301 tenant-a", got.ID, got.TenantID)
	}
}

// Tenant B can neither get nor list tenant A's zone.
func TestQRDBZoneDAO_TenantScopedLookups(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t)
	zoneQRDBSave(t, dao, 4401, "a.example.com.", "tenant-a")
	zoneQRDBSave(t, dao, 4402, "b.example.com.", "tenant-b")

	got, err := dao.GetByNameForTenant(ctx, "tenant-a", "a.example.com.")
	if err != nil || got.ID != 4401 {
		t.Fatalf("GetByNameForTenant(own) = %v, %v; want zone 4401", got, err)
	}
	if _, err := dao.GetByNameForTenant(ctx, "tenant-b", "a.example.com."); !zoneQRDBIsNotFound(err) {
		t.Fatalf("GetByNameForTenant(other tenant) = %v, want ErrNotFoundByIndex", err)
	}
	_, missingErr := dao.GetByNameForTenant(ctx, "tenant-b", "none.example.com.")
	_, foreignErr := dao.GetByNameForTenant(ctx, "tenant-b", "a.example.com.")
	// Each error names the zone asked for; with the names aligned, a foreign
	// zone's error must read exactly as a missing zone's.
	if !zoneQRDBIsNotFound(missingErr) || !zoneQRDBIsNotFound(foreignErr) ||
		strings.ReplaceAll(missingErr.Error(), "none.example.com.", "a.example.com.") != foreignErr.Error() {
		t.Fatalf("foreign zone error %v differs from missing zone error %v", foreignErr, missingErr)
	}

	page, err := dao.ListByTenant(ctx, "tenant-b", quicbaassdk.QRDBPageQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("ListByTenant: %v", err)
	}
	if len(page.Entities) != 1 || page.Entities[0].ID != 4402 {
		ids := make([]uint64, 0, len(page.Entities))
		for _, z := range page.Entities {
			ids = append(ids, z.ID)
		}
		t.Fatalf("ListByTenant(tenant-b) IDs = %v, want [4402]", ids)
	}
}
