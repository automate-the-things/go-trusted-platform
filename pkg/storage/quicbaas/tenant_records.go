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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// writeGuard keeps a check of stored records in place until the write that
// depends on it is done. Every Save and Delete of the DAO passes it, so two
// users of one DAO (the daemon's services and the webservice's handlers share
// the storage factory's) cannot interleave a check and a write. The writers of
// other DAOs and other nodes are kept out by the store: see Exclusive.
type writeGuard struct {
	mu sync.RWMutex
}

// writeGuardKey finds the recordsRead of a caller that holds the guard.
type writeGuardKey struct{ guard *writeGuard }

// recordsRead holds what LookupTenant read inside one run of Exclusive: the
// stored bytes by ID, nil for an ID with nothing stored.
type recordsRead struct {
	mu   sync.Mutex
	data map[uint64][]byte
}

// note keeps what the first read of id returned. A later read that differs
// does not replace it: the write then fails its condition and the run starts
// again.
func (r *recordsRead) note(id uint64, data []byte) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.data[id]; !ok {
		r.data[id] = data
	}
}

// wrote keeps what this run itself stored under id, nil for a delete.
func (r *recordsRead) wrote(id uint64, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data[id] = data
}

// of returns what was read under id, and whether it was read at all.
func (r *recordsRead) of(id uint64) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.data[id]
	return data, ok
}

// read returns the reads of the run of Exclusive that ctx belongs to, or nil.
func (g *writeGuard) read(ctx context.Context) *recordsRead {
	read, _ := ctx.Value(writeGuardKey{guard: g}).(*recordsRead)
	return read
}

func (g *writeGuard) held(ctx context.Context) bool { return g.read(ctx) != nil }

// conditionalStorage is implemented by storage that decides a condition on
// the stored record as part of the write itself, for every node of the store.
// Both methods report false, with nothing written, when the condition does not
// hold.
type conditionalStorage interface {
	// swapEntity stores data while the record still is expected, or, for a nil
	// expected, while there is none.
	swapEntity(ctx context.Context, entityType string, id uint64, expected, data []byte, shardID uint64) (bool, error)
	// deleteEntityIf removes the record while it still is expected.
	deleteEntityIf(ctx context.Context, entityType string, id uint64, expected []byte, shardID uint64) (bool, error)
}

// ErrRecordChanged refuses a write whose record another writer stored,
// replaced or removed after the read the write depends on.
type ErrRecordChanged struct {
	EntityType string
	ID         uint64
}

func (e ErrRecordChanged) Error() string {
	return fmt.Sprintf("record changed since it was read: type=%s, id=%d", e.EntityType, e.ID)
}

// settle turns the outcome of a conditional write into the DAO's answer and
// keeps what is stored now.
func (r *recordsRead) settle(entityType string, id uint64, data []byte, done bool, err error) error {
	if err != nil {
		return err
	}
	if !done {
		return ErrRecordChanged{EntityType: entityType, ID: id}
	}
	r.wrote(id, data)
	return nil
}

// write stores data under id. A record read in the same run of Exclusive is
// replaced only while it is what was read, when the storage can decide that.
func (d *GenericDAO[E]) write(ctx context.Context, id uint64, data []byte) error {
	read := d.read(ctx)
	expected, checked := read.of(id)
	store, ok := d.storage.(conditionalStorage)
	if !checked || !ok {
		return d.storage.Put(ctx, d.entityType, id, data, d.shardID)
	}
	done, err := store.swapEntity(ctx, d.entityType, id, expected, data, d.shardID)
	return read.settle(d.entityType, id, data, done, err)
}

// remove deletes id under the condition write has.
func (d *GenericDAO[E]) remove(ctx context.Context, id uint64) error {
	read := d.read(ctx)
	expected, checked := read.of(id)
	store, ok := d.storage.(conditionalStorage)
	if !checked || !ok || expected == nil {
		return d.storage.Delete(ctx, d.entityType, id, d.shardID)
	}
	done, err := store.deleteEntityIf(ctx, d.entityType, id, expected, d.shardID)
	return read.settle(d.entityType, id, nil, done, err)
}

// write stores entity as Save does, under the condition GenericDAO.write has.
func (d *QRDBGenericDAO[E]) write(ctx context.Context, entity E) error {
	id := entity.EntityID()
	read := d.read(ctx)
	expected, checked := read.of(id)
	store, ok := d.store.(conditionalWriter)
	if !checked || !ok {
		return d.dao.Save(ctx, entity)
	}
	data, err := json.Marshal(entity)
	if err != nil {
		return ErrSerializationFailed{EntityType: d.entityType, Cause: err}
	}
	done, err := swapKey(ctx, store, d.prefix+strconv.FormatUint(id, 10), expected, data)
	return read.settle(d.entityType, id, data, done, err)
}

// remove deletes entity under the condition write has.
func (d *QRDBGenericDAO[E]) remove(ctx context.Context, entity E) error {
	id := entity.EntityID()
	read := d.read(ctx)
	expected, checked := read.of(id)
	store, ok := d.store.(conditionalWriter)
	if !checked || !ok || expected == nil {
		return d.dao.Delete(ctx, entity)
	}
	done, err := store.CompareAndDelete(ctx, d.prefix+strconv.FormatUint(id, 10), expected)
	return read.settle(d.entityType, id, nil, done, err)
}

// enter admits one plain write and returns the function that ends it. Plain
// writes do not wait for one another, and one made inside Exclusive is part of
// it.
func (g *writeGuard) enter(ctx context.Context) func() {
	if g.held(ctx) {
		return func() {}
	}
	g.mu.RLock()
	return g.mu.RUnlock
}

// Exclusive runs fn while no other Save or Delete of this DAO runs. The
// DAO's writes made with the context fn receives are part of it; that context
// must not outlive fn. A call within fn runs directly.
//
// Another DAO or another node over the same store does not wait. A write in fn
// of an ID that fn looked up with LookupTenant is therefore made only while the
// store still holds what the lookup read; when it does not, fn runs again from
// the start, so it must decide on what it reads in the run it is in. The
// embedded store decides this condition. The remote transports offer no
// conditional write, and there Exclusive covers the writers of this DAO only.
func (g *writeGuard) Exclusive(ctx context.Context, fn func(ctx context.Context) error) error {
	if g.held(ctx) {
		return fn(ctx)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ErrContextCancelled{Operation: "Exclusive", Cause: err}
	}
	var err error
	for range maxExclusiveRuns {
		err = fn(context.WithValue(ctx, writeGuardKey{guard: g}, &recordsRead{data: map[uint64][]byte{}}))
		var changed ErrRecordChanged
		if !errors.As(err, &changed) {
			return err
		}
	}
	return err
}

// maxExclusiveRuns bounds how often Exclusive starts again. Each new run means
// that another writer finished one.
const maxExclusiveRuns = 16

// TenantLookup is the answer to a read of one ID on behalf of some tenants.
type TenantLookup int

const (
	// TenantLookupMissing says nothing is stored under the ID.
	TenantLookupMissing TenantLookup = iota
	// TenantLookupOwn says the record belongs to one of the tenants.
	TenantLookupOwn
	// TenantLookupForeign says the record belongs to somebody else, or that
	// its owner cannot be read. Nothing else of the record is decoded.
	TenantLookupForeign
)

// ownedBy reads only the owner of a stored record and reports whether it is
// one of tenantIDs, where "" is a record stored without a tenant. A record
// whose owner cannot be read is nobody's.
func ownedBy(data []byte, tenantIDs []string) bool {
	var owner struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(data, &owner); err != nil {
		return false
	}
	return slices.Contains(tenantIDs, owner.TenantID)
}

// LookupTenant reads id for tenantIDs. Unlike Get it answers a miss only when
// the store confirms it; every failed read is an error.
func (d *GenericDAO[E]) LookupTenant(ctx context.Context, id uint64, tenantIDs ...string) (E, TenantLookup, error) {
	var zero E
	if err := d.checkContext(ctx, "LookupTenant"); err != nil {
		return zero, TenantLookupMissing, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	strict, ok := d.storage.(entityLookup)
	if !ok {
		return zero, TenantLookupMissing, errNoStrictLookup{entityType: d.entityType}
	}
	data, found, err := strict.lookupEntity(ctx, d.entityType, id, d.shardID)
	if err != nil {
		return zero, TenantLookupMissing, err
	}
	if !found {
		d.read(ctx).note(id, nil)
		return zero, TenantLookupMissing, nil
	}
	if data == nil {
		data = []byte{} // stored, and empty: not the same as nothing stored
	}
	d.read(ctx).note(id, data)
	if !ownedBy(data, tenantIDs) {
		return zero, TenantLookupForeign, nil
	}
	entity := d.newEntity()
	if err := datastore.DecodeEntity(data, entity); err != nil {
		return zero, TenantLookupOwn, ErrDeserializationFailed{EntityType: d.entityType, Cause: err}
	}
	return entity, TenantLookupOwn, nil
}

// ListTenant returns every record of tenantIDs in ascending ID order. The
// raw-key store has no index, so the type is read once, but only the owner of
// another tenant's record is looked at. A damaged record of tenantIDs is left
// out with a warning, as Page does.
func (d *GenericDAO[E]) ListTenant(ctx context.Context, tenantIDs ...string) ([]E, error) {
	if err := d.checkContext(ctx, "ListTenant"); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	found := make([]E, 0)
	pageToken := ""
	for {
		stored, nextToken, err := d.storage.List(ctx, d.entityType, 1000, pageToken, d.shardID)
		if err != nil {
			return nil, err
		}
		for _, record := range stored {
			if !ownedBy(record.Data, tenantIDs) {
				continue
			}
			entity := d.newEntity()
			if err := datastore.DecodeEntity(record.Data, entity); err != nil {
				d.logger.Warn("Failed to deserialize entity", "type", d.entityType, "id", record.ID, "error", err)
				continue
			}
			found = append(found, entity)
		}
		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}
	sortByID(found)
	return found, nil
}

// aliased reports whether a stored record names aliasID as the ID its tenant
// knows it by. A record whose alias cannot be read is an error: it may be the
// one that is asked for.
func aliased(data []byte, aliasID uint64) (bool, error) {
	var record struct {
		AliasID uint64 `json:"alias_id"`
	}
	err := json.Unmarshal(data, &record)
	return err == nil && record.AliasID == aliasID, err
}

// LookupAlias returns the record of tenantIDs that carries aliasID, the one
// with the lowest ID when several do. A record that carries it and does not
// decode is an error, not a miss. Records of other tenants are not looked at.
func (d *GenericDAO[E]) LookupAlias(ctx context.Context, aliasID uint64, tenantIDs ...string) (E, TenantLookup, error) {
	var found E
	if err := d.checkContext(ctx, "LookupAlias"); err != nil {
		return found, TenantLookupMissing, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	lookup, lowest, pageToken := TenantLookupMissing, uint64(0), ""
	for {
		stored, nextToken, err := d.storage.List(ctx, d.entityType, 1000, pageToken, d.shardID)
		if err != nil {
			return found, TenantLookupMissing, err
		}
		for _, record := range stored {
			if !ownedBy(record.Data, tenantIDs) {
				continue
			}
			entity := d.newEntity()
			named, err := aliased(record.Data, aliasID)
			if err == nil && named {
				err = datastore.DecodeEntity(record.Data, entity)
			}
			if err != nil {
				return found, TenantLookupOwn, ErrDeserializationFailed{EntityType: d.entityType, Cause: err}
			}
			if named && (lookup == TenantLookupMissing || record.ID < lowest) {
				found, lookup, lowest = entity, TenantLookupOwn, record.ID
				d.read(ctx).note(record.ID, record.Data)
			}
		}
		if nextToken == "" {
			return found, lookup, nil
		}
		pageToken = nextToken
	}
}

func sortByID[E interface{ EntityID() uint64 }](found []E) {
	sort.Slice(found, func(i, j int) bool { return found[i].EntityID() < found[j].EntityID() })
}

// LookupTenant reads id for tenantIDs; see GenericDAO.LookupTenant.
func (d *QRDBGenericDAO[E]) LookupTenant(ctx context.Context, id uint64, tenantIDs ...string) (E, TenantLookup, error) {
	var zero E
	data, err := d.store.Get(ctx, d.prefix+strconv.FormatUint(id, 10))
	if err != nil || data == nil {
		err = d.classifyGetError(ctx, id, err)
		var missing ErrNotFound
		if errors.As(err, &missing) {
			d.read(ctx).note(id, nil)
			return zero, TenantLookupMissing, nil
		}
		return zero, TenantLookupMissing, err
	}
	d.read(ctx).note(id, data)
	if !ownedBy(data, tenantIDs) {
		return zero, TenantLookupForeign, nil
	}
	entity := d.newEntity()
	if err := datastore.DecodeEntity(data, entity); err != nil {
		return zero, TenantLookupOwn, fmt.Errorf("qrdb generic dao %q: decode entity %d: %w", d.entityType, id, err)
	}
	return entity, TenantLookupOwn, nil
}

// ListTenant returns every record of tenantIDs in ascending ID order, read
// through the TenantID index and then re-read as exact does. A record that
// was deleted or changed owner since the index answered is left out.
func (d *QRDBGenericDAO[E]) ListTenant(ctx context.Context, tenantIDs ...string) ([]E, error) {
	found := make([]E, 0)
	for _, tenantID := range tenantIDs {
		indexed, err := d.dao.QueryByIndex(ctx, "TenantID", tenantID)
		if err != nil {
			if quicbaassdk.IsDAONotFound(err) {
				continue
			}
			return nil, fmt.Errorf("qrdb generic dao %q: list tenant %q: %w", d.entityType, tenantID, err)
		}
		for _, entity := range indexed {
			current, owner, err := d.LookupTenant(ctx, entity.EntityID(), tenantID)
			if err != nil {
				return nil, err
			}
			if owner == TenantLookupOwn {
				found = append(found, current)
			}
		}
	}
	sortByID(found)
	return found, nil
}

// LookupAlias returns the record of tenantIDs that carries aliasID; see
// GenericDAO.LookupAlias. The index names the tenants' records, and each is
// read from the store.
func (d *QRDBGenericDAO[E]) LookupAlias(ctx context.Context, aliasID uint64, tenantIDs ...string) (E, TenantLookup, error) {
	var none E
	own, err := d.ListTenant(ctx, tenantIDs...)
	if err != nil {
		return none, TenantLookupMissing, err
	}
	for _, entity := range own {
		data, err := json.Marshal(entity)
		if err != nil {
			return none, TenantLookupOwn, ErrSerializationFailed{EntityType: d.entityType, Cause: err}
		}
		named, err := aliased(data, aliasID)
		if err != nil {
			return none, TenantLookupOwn, ErrDeserializationFailed{EntityType: d.entityType, Cause: err}
		}
		if named {
			return entity, TenantLookupOwn, nil
		}
	}
	return none, TenantLookupMissing, nil
}

// ProfileRulesMatch reports whether a profile's match rules fit a machine, in
// the letter case FindMatchingProfile compares them in.
func ProfileRulesMatch(profile *entities.DeviceProfile, macAddr, serial, model string) bool {
	return profile.MatchRules != nil &&
		normalizedMatchRules(profile.MatchRules).Matches(strings.ToLower(macAddr), strings.ToUpper(serial), model)
}
