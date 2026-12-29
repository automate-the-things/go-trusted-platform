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

package eab

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// newQRDBTestStore returns an in-memory qrdb store that serves the indexes
// the DAO registers from the entity's index tags (qrdb_fake_store_test.go).
func newQRDBTestStore(t *testing.T) quicbaassdk.QRDBKVStore {
	t.Helper()
	return newQRDBFakeStore()
}

// newQRDBTestDAO builds the DAO on store; a store that cannot serve the
// entity's indexes fails the test, it is never skipped.
func newQRDBTestDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBDAO {
	t.Helper()
	dao, err := NewQRDBDAO(store, logging.DefaultLogger())
	if err != nil {
		t.Fatalf("NewQRDBDAO: %v", err)
	}
	return dao
}

// eabCountingStore records the key of every Get and the prefix of every Scan
// and List. Embedding passes RegisterEntityIndexes and the index reads through.
type eabCountingStore struct {
	quicbaassdk.QRDBKVStore
	mu   sync.Mutex
	keys []string
}

func (s *eabCountingStore) record(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, key)
}

func (s *eabCountingStore) Get(ctx context.Context, key string) ([]byte, error) {
	s.record(key)
	return s.QRDBKVStore.Get(ctx, key)
}

func (s *eabCountingStore) Scan(ctx context.Context, prefix string, fn func(string, []byte) error) error {
	s.record("scan:" + prefix)
	return s.QRDBKVStore.Scan(ctx, prefix, func(key string, value []byte) error {
		s.record(key)
		return fn(key, value)
	})
}

func (s *eabCountingStore) List(ctx context.Context, prefix string) ([]string, error) {
	s.record("list:" + prefix)
	return s.QRDBKVStore.List(ctx, prefix)
}

func (s *eabCountingStore) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// TestQRDBDAO_FindByKeyID_RowPutBeforeDAO proves the KeyID index is built
// for a row that existed before the DAO registered its indexes (backfill),
// and that the HMAC key reads back unchanged.
func TestQRDBDAO_FindByKeyID_RowPutBeforeDAO(t *testing.T) {
	ctx := context.Background()
	store := newQRDBTestStore(t)

	cred := &EABCredential{
		ID: 4242, KeyID: "kid-before", HMACKey: []byte{0x00, 0x01, 0xfe, 0xff, 0x10},
		TenantID: "tenant-a", ExpiresAt: time.Now().Add(time.Hour).Unix(), Status: 1,
	}
	data, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, entityTypeEABCredential+"/"+strconv.FormatUint(cred.ID, 10), data); err != nil {
		t.Fatalf("put raw row: %v", err)
	}

	dao := newQRDBTestDAO(t, store)
	got, err := dao.FindByKeyID(ctx, "kid-before")
	if err != nil {
		t.Fatalf("FindByKeyID of a row Put before the DAO (qrdb index backfill): %v", err)
	}
	if got.ID != cred.ID || !bytes.Equal(got.HMACKey, cred.HMACKey) {
		t.Fatalf("read back %+v, want ID %d and HMACKey %x", got, cred.ID, cred.HMACKey)
	}

	_, err = dao.FindByKeyID(ctx, "kid-missing")
	var nf quicbaas.ErrNotFoundByIndex
	if !errors.As(err, &nf) {
		t.Fatalf("missing KeyID: got %v, want ErrNotFoundByIndex", err)
	}
}

// TestQRDBDAO_FindByTenantID_ReadsNoOtherTenant proves the tenant listing
// walks the TenantID index and never reads a tenant B record.
func TestQRDBDAO_FindByTenantID_ReadsNoOtherTenant(t *testing.T) {
	ctx := context.Background()
	counting := &eabCountingStore{QRDBKVStore: newQRDBTestStore(t)}
	dao := newQRDBTestDAO(t, counting)

	bKeys := map[string]bool{}
	for i := 0; i < 3; i++ {
		a := &EABCredential{KeyID: "kid-a-" + strconv.Itoa(i), TenantID: "tenant-a"}
		b := &EABCredential{KeyID: "kid-b-" + strconv.Itoa(i), TenantID: "tenant-b"}
		if err := dao.Save(ctx, a); err != nil {
			t.Fatalf("save a: %v", err)
		}
		if err := dao.Save(ctx, b); err != nil {
			t.Fatalf("save b: %v", err)
		}
		bKeys[entityTypeEABCredential+"/"+strconv.FormatUint(b.ID, 10)] = true
	}

	counting.mu.Lock()
	counting.keys = nil
	counting.mu.Unlock()

	got, err := dao.FindByTenantID(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("FindByTenantID: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("FindByTenantID(tenant-a) = %d rows, want 3", len(got))
	}
	for _, c := range got {
		if c.TenantID != "tenant-a" {
			t.Fatalf("tenant-a listing returned %q row %d", c.TenantID, c.ID)
		}
	}
	for _, key := range counting.recorded() {
		if bKeys[key] || strings.HasPrefix(key, "scan:"+entityTypeEABCredential) || strings.HasPrefix(key, "list:"+entityTypeEABCredential) {
			t.Fatalf("tenant-a listing read %q (tenant B key or a type-wide scan)", key)
		}
	}
}

// TestQRDBDAO_FindByProfileID_ReadsNoOtherProfile pins F4 of the #2866
// review: a profile's credentials come from the ProfileID index, so the
// lookup reads neither another profile's rows nor every tenant's credentials.
func TestQRDBDAO_FindByProfileID_ReadsNoOtherProfile(t *testing.T) {
	ctx := context.Background()
	counting := &eabCountingStore{QRDBKVStore: newQRDBTestStore(t)}
	dao := newQRDBTestDAO(t, counting)

	otherKeys := map[string]bool{}
	for i := 0; i < 3; i++ {
		mine := &EABCredential{KeyID: "kid-p7-" + strconv.Itoa(i), ProfileID: 7, TenantID: "tenant-" + strconv.Itoa(i)}
		other := &EABCredential{KeyID: "kid-p8-" + strconv.Itoa(i), ProfileID: 8, TenantID: "tenant-" + strconv.Itoa(i)}
		if err := dao.Save(ctx, mine); err != nil {
			t.Fatalf("save profile 7: %v", err)
		}
		if err := dao.Save(ctx, other); err != nil {
			t.Fatalf("save profile 8: %v", err)
		}
		otherKeys[entityTypeEABCredential+"/"+strconv.FormatUint(other.ID, 10)] = true
	}

	counting.mu.Lock()
	counting.keys = nil
	counting.mu.Unlock()

	got, err := dao.FindByProfileID(ctx, 7)
	if err != nil {
		t.Fatalf("FindByProfileID: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("FindByProfileID(7) = %d rows, want 3", len(got))
	}
	for _, c := range got {
		if c.ProfileID != 7 {
			t.Fatalf("profile 7 lookup returned profile %d row %d", c.ProfileID, c.ID)
		}
	}
	for _, key := range counting.recorded() {
		if otherKeys[key] || strings.HasPrefix(key, "scan:"+entityTypeEABCredential) || strings.HasPrefix(key, "list:"+entityTypeEABCredential) {
			t.Fatalf("profile 7 lookup read %q (another profile's key or a type-wide scan)", key)
		}
	}

	none, err := dao.FindByProfileID(ctx, 9)
	if err != nil {
		t.Fatalf("FindByProfileID(9): %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("FindByProfileID(9) = %d rows, want 0", len(none))
	}
}

// TestQRDBDAO_SameKeyIDConcurrentSaves proves the unique KeyID index lets
// exactly one of two concurrent new credentials with one KeyID be stored.
// SaveIfAbsent cannot be used: it keys on the entity ID, and the pinned
// store has no PutIfAbsent (ErrAtomicWriteUnsupported).
func TestQRDBDAO_SameKeyIDConcurrentSaves(t *testing.T) {
	ctx := context.Background()
	dao := newQRDBTestDAO(t, newQRDBTestStore(t))

	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = dao.Save(ctx, &EABCredential{KeyID: "kid-race", TenantID: "tenant-" + strconv.Itoa(i)})
		}(i)
	}
	close(start)
	wg.Wait()

	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent same-KeyID saves: %d succeeded (errors %v), want exactly 1", ok, errs)
	}
	if _, err := dao.FindByKeyID(ctx, "kid-race"); err != nil {
		t.Fatalf("FindByKeyID after the race: %v", err)
	}
}

// TestQRDBDAO_ExpirySweep proves FindExpired and DeleteExpired act only on
// expired rows and never on ExpiresAt 0 ("never").
//
// The ExpiresAt index compares values as strings: Unix seconds order
// correctly only while every value has 10 digits (2001-09-09 to 2286-11-20),
// which every value below has.
func TestQRDBDAO_ExpirySweep(t *testing.T) {
	ctx := context.Background()
	dao := newQRDBTestDAO(t, newQRDBTestStore(t))
	now := time.Unix(1_800_000_000, 0)
	rows := map[string]int64{
		"kid-never":   0,
		"kid-expired": now.Add(-time.Hour).Unix(),
		"kid-old":     now.Add(-24 * time.Hour).Unix(),
		"kid-live":    now.Add(time.Hour).Unix(),
		"kid-now":     now.Unix(),
	}
	for kid, exp := range rows {
		if exp != 0 && len(strconv.FormatInt(exp, 10)) != 10 {
			t.Fatalf("test value %d is not 10 digits", exp)
		}
		if err := dao.Save(ctx, &EABCredential{KeyID: kid, TenantID: "tenant-a", ExpiresAt: exp}); err != nil {
			t.Fatalf("save %s: %v", kid, err)
		}
	}

	expired, err := dao.FindExpired(ctx, now)
	if err != nil {
		t.Fatalf("FindExpired: %v", err)
	}
	gotKIDs := map[string]bool{}
	for _, c := range expired {
		gotKIDs[c.KeyID] = true
	}
	if len(gotKIDs) != 2 || !gotKIDs["kid-expired"] || !gotKIDs["kid-old"] {
		t.Fatalf("FindExpired = %v, want kid-expired and kid-old", gotKIDs)
	}

	n, err := dao.DeleteExpired(ctx, now)
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpired = %d, %v; want 2", n, err)
	}
	for _, kid := range []string{"kid-never", "kid-live", "kid-now"} {
		if _, err := dao.FindByKeyID(ctx, kid); err != nil {
			t.Fatalf("%s gone after DeleteExpired: %v", kid, err)
		}
	}
	for _, kid := range []string{"kid-expired", "kid-old"} {
		if _, err := dao.FindByKeyID(ctx, kid); err == nil {
			t.Fatalf("%s still present after DeleteExpired", kid)
		}
	}
}

// TestEABCredential_HMACKeyOnlyInEntityRow pins #2416 option (a) (ruling
// 1372): the EAB HMAC key is a field of the EAB credential entity, stored
// only in the entity's own row under the tenant-DEK barrier. It must not be
// left out of the row (json "-" would mean a side store such as a Secrets
// client), and no index tag may copy it into a qrdb index row, where the
// engine keeps indexed values outside the entity.
func TestEABCredential_HMACKeyOnlyInEntityRow(t *testing.T) {
	typ := reflect.TypeOf(EABCredential{})
	field, ok := typ.FieldByName("HMACKey")
	if !ok {
		t.Fatal("EABCredential has no HMACKey field: the key must live on the entity")
	}
	if got := field.Tag.Get("json"); got != "hmac_key" {
		t.Fatalf("HMACKey json tag = %q, want %q: the key must be serialised into the entity row", got, "hmac_key")
	}
	if strings.Contains(strings.ToLower(string(field.Tag)), "index") {
		t.Fatalf("HMACKey tag %q carries an index tag: the engine would copy the key into an index row", field.Tag)
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		for _, key := range []string{"index", "compound_index", "unique"} {
			if strings.Contains(strings.ToLower(f.Tag.Get(key)), "hmac") {
				t.Fatalf("field %s index tag %q names the HMAC key", f.Name, f.Tag.Get(key))
			}
		}
	}

	hmacKey := []byte("eab-hmac-key-2416-only-in-entity")
	cred := &EABCredential{ID: 7171, KeyID: "kid-barrier", HMACKey: hmacKey, TenantID: "tenant-a"}
	row, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(row, []byte(base64.StdEncoding.EncodeToString(hmacKey))) {
		t.Fatalf("entity row %s does not carry the HMAC key", row)
	}
	var back EABCredential
	if err := json.Unmarshal(row, &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.HMACKey, hmacKey) {
		t.Fatalf("HMAC key read back from the entity row = %x, want %x", back.HMACKey, hmacKey)
	}
}
