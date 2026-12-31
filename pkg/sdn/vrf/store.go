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

package vrf

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
)

const (
	// entityType is the entity type the VRF records are stored under.
	entityType = "sdn_tenant_vrf"

	// listPageSize is the page size of a List call to the client.
	listPageSize = 100
)

// Store keeps the VRF records. A record's key is its L3VNI, so the record
// itself is the claim of its number: one Create is the commit point of an
// assignment, and no claim can be left behind without its record.
type Store interface {
	// Create writes a record under its L3VNI only when that L3VNI has no
	// record, and reports whether it did. The store decides it, so of two
	// daemons that create one L3VNI, one is refused.
	Create(ctx context.Context, v VRF) (bool, error)
	// Delete removes the record v only while it is stored as v, and reports
	// whether it did: an L3VNI another tenant holds by now is left alone.
	Delete(ctx context.Context, v VRF) (bool, error)
	// List returns every record, of every environment. A record that does
	// not decode or does not fit is an ErrRecord, never skipped.
	List(ctx context.Context) ([]VRF, error)
}

// Client is the narrow set of entity calls the stored implementation needs.
type Client interface {
	// Create stores a value under the entity type and ID only when nothing
	// is stored there, and reports whether it did.
	Create(ctx context.Context, entityType string, id uint64, data []byte) (bool, error)
	// CompareAndDelete removes an entity only while its value is expected,
	// and reports whether it did.
	CompareAndDelete(ctx context.Context, entityType string, id uint64, expected []byte) (bool, error)
	// List retrieves entities a page at a time; an empty next token ends
	// the list.
	List(ctx context.Context, entityType string, pageSize uint64, pageToken string) ([]*service.Entity, string, error)
}

// ClientStore is the Store kept in go-quicbaas. VRF records are
// system-level: the caller hands in a client of the system tenant, never a
// tenant's own client, so one tenant can neither read nor change another's
// assignment and every tenant's record is in one place.
type ClientStore struct {
	client Client

	// lowestL3VNI and highestL3VNI bound the tenant L3VNIs of every
	// environment: number 1 of the first and the last number of the last.
	lowestL3VNI, highestL3VNI uint32
}

// NewStore returns the Store kept through client, a client of the system
// tenant. A nil client is refused.
func NewStore(client Client) (*ClientStore, error) {
	if client == nil {
		return nil, ErrConfig{Reason: "store client is nil"}
	}
	lowest, err := tenantL3VNI(netplan.MinEnvironment, 1)
	if err != nil {
		return nil, err
	}
	highest, err := tenantL3VNI(netplan.MaxEnvironment, netplan.MaxTenantVRF)
	if err != nil {
		return nil, err
	}
	return &ClientStore{client: client, lowestL3VNI: lowest, highestL3VNI: highest}, nil
}

// tenantL3VNI returns the L3VNI the plan of environment e gives tenant VRF
// number n.
func tenantL3VNI(e uint16, n uint32) (uint32, error) {
	p, err := netplan.New(netplan.Environment{ID: e}, nil)
	if err != nil {
		return 0, fmt.Errorf("vrf: plan of environment %d: %w", e, err)
	}
	return p.TenantL3VNI(n)
}

// Create writes v under its L3VNI unless that L3VNI has a record.
func (s *ClientStore) Create(ctx context.Context, v VRF) (bool, error) {
	if err := s.checkRecord(uint64(v.L3VNI), v); err != nil {
		return false, err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return false, fmt.Errorf("vrf: encode record %d: %w", v.L3VNI, err)
	}
	created, err := s.client.Create(ctx, entityType, uint64(v.L3VNI), data)
	if err != nil {
		return false, fmt.Errorf("vrf: create record %d: %w", v.L3VNI, err)
	}
	return created, nil
}

// Delete removes the record v while it is stored as v.
func (s *ClientStore) Delete(ctx context.Context, v VRF) (bool, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return false, fmt.Errorf("vrf: encode record %d: %w", v.L3VNI, err)
	}
	deleted, err := s.client.CompareAndDelete(ctx, entityType, uint64(v.L3VNI), data)
	if err != nil {
		return false, fmt.Errorf("vrf: delete record %d: %w", v.L3VNI, err)
	}
	return deleted, nil
}

// List returns every record, following the page marker to the end. A marker
// that comes back a second time is an ErrPageToken, never a partial list.
func (s *ClientStore) List(ctx context.Context) ([]VRF, error) {
	var out []VRF
	var token string
	seen := map[string]struct{}{}
	for {
		entities, next, err := s.client.List(ctx, entityType, listPageSize, token)
		if err != nil {
			return nil, fmt.Errorf("vrf: list records: %w", err)
		}
		for _, e := range entities {
			if e == nil {
				return nil, ErrRecord{Reason: "nil entity in list"}
			}
			var v VRF
			if err := json.Unmarshal(e.Data, &v); err != nil {
				return nil, ErrRecord{ID: e.ID, Reason: "does not decode: " + err.Error()}
			}
			if err := s.checkRecord(e.ID, v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if next == "" {
			return out, nil
		}
		if _, dup := seen[next]; dup {
			return nil, ErrPageToken{Token: next}
		}
		seen[next] = struct{}{}
		token = next
	}
}

// checkRecord refuses a record whose id, number, L3VNI and name disagree,
// or which names no tenant. An L3VNI is a multiple of netplan.VNIBlock plus
// the VRF number, inside the tenant L3VNIs of the environments: an overlay
// VNI, or an L3VNI of a block no environment has, is refused.
func (s *ClientStore) checkRecord(id uint64, v VRF) error {
	switch {
	case v.TenantID == "":
		return ErrRecord{ID: id, Reason: "names no tenant"}
	case id != uint64(v.L3VNI):
		return ErrRecord{ID: id, Reason: fmt.Sprintf("id is not its L3VNI %d", v.L3VNI)}
	case v.Number < 1 || v.Number > netplan.MaxTenantVRF:
		return ErrRecord{ID: id, Reason: fmt.Sprintf("number %d is outside 1-%d", v.Number, netplan.MaxTenantVRF)}
	case v.L3VNI < s.lowestL3VNI || v.L3VNI > s.highestL3VNI:
		return ErrRecord{ID: id, Reason: fmt.Sprintf("L3VNI %d is outside every environment's tenant VRFs, %d-%d",
			v.L3VNI, s.lowestL3VNI, s.highestL3VNI)}
	case v.L3VNI%netplan.VNIBlock != v.Number:
		return ErrRecord{ID: id, Reason: fmt.Sprintf("L3VNI %d does not carry number %d", v.L3VNI, v.Number)}
	case v.Name != Name(v.Number):
		return ErrRecord{ID: id, Reason: fmt.Sprintf("name %q is not %q", v.Name, Name(v.Number))}
	}
	return nil
}
