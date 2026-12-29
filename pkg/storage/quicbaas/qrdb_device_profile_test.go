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

// profileQRDBDAO builds a QRDBDeviceProfileDAO over store, or fails the test.
func profileQRDBDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBDeviceProfileDAO {
	t.Helper()
	dao, err := NewQRDBDeviceProfileDAO(store)
	if err != nil {
		t.Fatalf("new qrdb device profile dao: %v", err)
	}
	return dao
}

// profileQRDBIsNotFound reports whether err is a profile not-found error.
func profileQRDBIsNotFound(err error) bool {
	var nf ErrNotFoundByIndex
	return errors.As(err, &nf) && nf.EntityType == entityTypeDeviceProfile
}

// Every lookup finds the profile its rule or field names, in the case rules
// of DeviceProfileDAO, and reports ErrNotFoundByIndex for an input nothing
// matches. The indexed lookups make no full scan.
func TestQRDBDeviceProfileDAO_EveryLookup(t *testing.T) {
	ctx := context.Background()
	store := newIndexServingStore()
	dao := profileQRDBDAO(t, store)
	profiles := []*entities.DeviceProfile{
		{ID: 71, TenantID: "tenant-a", Name: "mac", Model: "r650", MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00"}},
		{ID: 72, TenantID: "tenant-a", Name: "serial", Model: "r750", MatchRules: &entities.ProfileMatchRules{SerialPrefix: "abc"}},
		{ID: 73, TenantID: "tenant-b", Name: "ek", EKSerial: "0A1B2C"},
		{ID: 74, TenantID: "tenant-b", Name: "dice", DICEDeviceID: "deadbeef"},
		{ID: 75, TenantID: "tenant-b", Name: "exact-mac", MACAddress: "AA:BB:CC:DD:EE:FF"},
		{ID: 76, TenantID: "tenant-b", Name: "model-rule", MatchRules: &entities.ProfileMatchRules{Model: "x10"}},
	}
	for _, p := range profiles {
		if err := dao.Save(ctx, p); err != nil {
			t.Fatalf("save profile %d: %v", p.ID, err)
		}
	}

	tests := []struct {
		name   string
		lookup func(string) (*entities.DeviceProfile, error)
		hit    string
		wantID uint64
		miss   string
	}{
		{"GetByModel", func(v string) (*entities.DeviceProfile, error) { return dao.GetByModel(ctx, v) }, "r750", 72, "r999"},
		{"FindByMACPrefix", func(v string) (*entities.DeviceProfile, error) { return dao.FindByMACPrefix(ctx, v) }, "52:54:00:AB:CD:EF", 71, "10:00:00:00:00:01"},
		{"FindBySerialPrefix", func(v string) (*entities.DeviceProfile, error) { return dao.FindBySerialPrefix(ctx, v) }, "abc-123", 72, "XYZ-1"},
		{"FindMatchingProfile", func(v string) (*entities.DeviceProfile, error) { return dao.FindMatchingProfile(ctx, "", "", v) }, "x10", 76, "x99"},
		{"FindByEKSerial", func(v string) (*entities.DeviceProfile, error) { return dao.FindByEKSerial(ctx, v) }, "0a1b2c", 73, "FFFF"},
		{"FindByDICEDeviceID", func(v string) (*entities.DeviceProfile, error) { return dao.FindByDICEDeviceID(ctx, v) }, "DEADBEEF", 74, "cafe"},
		{"FindByExactMAC", func(v string) (*entities.DeviceProfile, error) { return dao.FindByExactMAC(ctx, v) }, "aa:bb:cc:dd:ee:ff", 75, "aa:bb:cc:dd:ee:00"},
		{"FindConfigForDevice/ek", func(v string) (*entities.DeviceProfile, error) { return dao.FindConfigForDevice(ctx, v, "") }, "0A1B2C", 73, "FFFF"},
		{"FindConfigForDevice/mac", func(v string) (*entities.DeviceProfile, error) { return dao.FindConfigForDevice(ctx, "FFFF", v) }, "AA:BB:CC:DD:EE:FF", 75, "aa:bb:cc:dd:ee:00"},
		{"FindConfigForDevice/prefix", func(v string) (*entities.DeviceProfile, error) { return dao.FindConfigForDevice(ctx, "", v) }, "52:54:00:00:00:01", 71, "10:00:00:00:00:01"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.lookup(tc.hit)
			if err != nil || got.ID != tc.wantID {
				t.Fatalf("%s(%q) = %v, %v; want profile %d", tc.name, tc.hit, got, err, tc.wantID)
			}
			if got, err := tc.lookup(tc.miss); !profileQRDBIsNotFound(err) {
				t.Fatalf("%s(%q) = %v, %v; want ErrNotFoundByIndex", tc.name, tc.miss, got, err)
			}
		})
	}

	before := store.(scanCounter).scanCount()
	if _, err := dao.GetByModel(ctx, "r650"); err != nil {
		t.Fatalf("GetByModel: %v", err)
	}
	page, err := dao.ListByTenant(ctx, "tenant-a", quicbaassdk.QRDBPageQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("ListByTenant: %v", err)
	}
	if len(page.Entities) != 2 || page.Entities[0].ID != 71 || page.Entities[1].ID != 72 {
		t.Fatalf("ListByTenant(tenant-a) = %d profiles, want 71 and 72", len(page.Entities))
	}
	assertNoScan(t, store.(scanCounter), before, "GetByModel and ListByTenant")

	// The unindexed lookups read the type in one pass.
	before = store.(scanCounter).scanCount()
	if _, err := dao.FindConfigForDevice(ctx, "", "10:00:00:00:00:01"); !profileQRDBIsNotFound(err) {
		t.Fatalf("FindConfigForDevice(miss) = %v, want ErrNotFoundByIndex", err)
	}
	if got := store.(scanCounter).scanCount() - before; got != 2 {
		t.Fatalf("FindConfigForDevice by MAC made %d scans, want 2 (exact MAC, then prefix rules)", got)
	}
}

// moveOnReReadStore runs move just before the second Get of key: the re-read
// that follows the index query's own read.
type moveOnReReadStore struct {
	quicbaassdk.QRDBKVStore
	key  string
	gets int
	move func()
}

func (s *moveOnReReadStore) Get(ctx context.Context, key string) ([]byte, error) {
	if key == s.key {
		s.gets++
		if s.gets == 2 {
			s.move()
		}
	}
	return s.QRDBKVStore.Get(ctx, key)
}

// A profile whose model or tenant changes between the index query and the
// re-read is not answered: it no longer is what the caller asked for.
func TestQRDBDeviceProfileDAO_IndexedLookupsDropProfileMovedDuringRead(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, moved *entities.DeviceProfile) (*QRDBDeviceProfileDAO, *moveOnReReadStore) {
		t.Helper()
		base := newIndexServingStore()
		writer := profileQRDBDAO(t, base)
		for _, p := range []*entities.DeviceProfile{
			{ID: 71, TenantID: "tenant-a", Model: "r650"},
			{ID: 72, TenantID: "tenant-a", Model: "r650"},
		} {
			if err := writer.Save(ctx, p); err != nil {
				t.Fatalf("save profile %d: %v", p.ID, err)
			}
		}
		store := &moveOnReReadStore{QRDBKVStore: base, key: entityTypeDeviceProfile + "/71", move: func() {
			if err := writer.Save(ctx, moved); err != nil {
				t.Errorf("move profile: %v", err)
			}
		}}
		return profileQRDBDAO(t, store), store
	}

	t.Run("GetByModel", func(t *testing.T) {
		dao, store := setup(t, &entities.DeviceProfile{ID: 71, TenantID: "tenant-a", Model: "r750"})
		got, err := dao.GetByModel(ctx, "r650")
		if err != nil || got.ID != 72 || got.Model != "r650" {
			t.Fatalf("GetByModel(r650) = %+v, %v; want profile 72", got, err)
		}
		if store.gets != 2 {
			t.Fatalf("profile 71 read %d times; want the index query's read and the re-read", store.gets)
		}
	})
	t.Run("ListByTenant", func(t *testing.T) {
		dao, store := setup(t, &entities.DeviceProfile{ID: 71, TenantID: "tenant-b", Model: "r650"})
		page, err := dao.ListByTenant(ctx, "tenant-a", quicbaassdk.QRDBPageQuery{Page: 1, PageSize: 10})
		if err != nil {
			t.Fatalf("ListByTenant: %v", err)
		}
		if len(page.Entities) != 1 {
			t.Fatalf("ListByTenant(tenant-a) = %d profiles; want only 72", len(page.Entities))
		}
		if page.Entities[0].ID != 72 {
			t.Fatalf("ListByTenant(tenant-a) = %+v; want profile 72", page.Entities[0])
		}
		if store.gets != 2 {
			t.Fatalf("profile 71 read %d times; want the index query's read and the re-read", store.gets)
		}
	})
}

// failingScanStore is a store whose Scan fails.
type failingScanStore struct {
	quicbaassdk.QRDBKVStore
}

var errTestScan = errors.New("test: scan failed")

func (failingScanStore) Scan(context.Context, string, func(string, []byte) error) error {
	return errTestScan
}

// A failed read, or a record that does not decode, is returned by
// FindConfigForDevice; neither is read as a miss that falls through to the
// next lookup.
func TestQRDBDeviceProfileDAO_FindConfigForDevice_ReadErrorIsReturned(t *testing.T) {
	ctx := context.Background()

	failing := profileQRDBDAO(t, failingScanStore{QRDBKVStore: newIndexServingStore()})
	if _, err := failing.FindConfigForDevice(ctx, "0A1B2C", "aa:bb:cc:dd:ee:ff"); !errors.Is(err, errTestScan) {
		t.Fatalf("FindConfigForDevice on a failing store = %v, want the scan error", err)
	}

	store := newIndexServingStore()
	dao := profileQRDBDAO(t, store)
	// A matching profile behind the corrupt record: the prefix rule would
	// find it if the corrupt record were read as a miss.
	if err := dao.Save(ctx, &entities.DeviceProfile{ID: 81, TenantID: "tenant-a", MatchRules: &entities.ProfileMatchRules{MACPrefix: "aa:bb"}}); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	if err := store.Put(ctx, entityTypeDeviceProfile+"/80", []byte("{not json")); err != nil {
		t.Fatalf("put corrupt record: %v", err)
	}
	_, err := dao.FindConfigForDevice(ctx, "0A1B2C", "aa:bb:cc:dd:ee:ff")
	var decodeErr ErrDeserializationFailed
	if !errors.As(err, &decodeErr) {
		t.Fatalf("FindConfigForDevice past a corrupt record = %v, want ErrDeserializationFailed", err)
	}
}
