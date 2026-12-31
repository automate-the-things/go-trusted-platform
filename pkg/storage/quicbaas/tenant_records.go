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
// the storage factory's) cannot interleave a check and a write. It covers the
// writers of this process: the store has no conditional write to offer.
type writeGuard struct {
	mu sync.RWMutex
}

// writeGuardKey marks a context whose caller already holds the guard.
type writeGuardKey struct{ guard *writeGuard }

func (g *writeGuard) held(ctx context.Context) bool {
	held, _ := ctx.Value(writeGuardKey{guard: g}).(bool)
	return held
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
func (g *writeGuard) Exclusive(ctx context.Context, fn func(ctx context.Context) error) error {
	if g.held(ctx) {
		return fn(ctx)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ErrContextCancelled{Operation: "Exclusive", Cause: err}
	}
	return fn(context.WithValue(ctx, writeGuardKey{guard: g}, true))
}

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
	if err != nil || !found {
		return zero, TenantLookupMissing, err
	}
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
			return zero, TenantLookupMissing, nil
		}
		return zero, TenantLookupMissing, err
	}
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

// ProfileRulesMatch reports whether a profile's match rules fit a machine, in
// the letter case FindMatchingProfile compares them in.
func ProfileRulesMatch(profile *entities.DeviceProfile, macAddr, serial, model string) bool {
	return profile.MatchRules != nil &&
		normalizedMatchRules(profile.MatchRules).Matches(strings.ToLower(macAddr), strings.ToUpper(serial), model)
}
