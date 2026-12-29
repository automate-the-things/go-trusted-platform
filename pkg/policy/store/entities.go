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

package store

import "time"

// entityTypeModule is the datastore entity type of a stored Rego module.
const entityTypeModule = "PolicyModule"

// Module is a Rego module held in the datastore. Name is the policy name the
// OPA engine loads it under; a module named like an embedded policy takes
// that policy's place, and deleting it brings the embedded one back.
type Module struct {
	ID        uint64    `json:"id"`
	Name      string    `json:"name"`
	Rego      string    `json:"rego"`
	UpdatedAt time.Time `json:"updated_at"`
}

// EntityID implements entities.KeyValueEntity.
func (m *Module) EntityID() uint64 { return m.ID }

// SetEntityID implements entities.KeyValueEntity.
func (m *Module) SetEntityID(id uint64) { m.ID = id }

// FNV-1a 64-bit parameters.
const (
	fnvOffset64 uint64 = 14695981039346656037
	fnvPrime64  uint64 = 1099511628211
)

// recordID derives a record ID (FNV-1a) from an entity kind and its natural
// key, so a record is found by key without a secondary index. The parts are
// separated by a zero byte, which no policy name contains. ID 0 means "assign
// one" to the DAO, so it is never returned.
func recordID(kind string, parts ...string) uint64 {
	h := fnvOffset64
	mix := func(s string) {
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= fnvPrime64
		}
	}
	mix(kind)
	for _, p := range parts {
		mix("\x00")
		mix(p)
	}
	if h == 0 {
		return 1
	}
	return h
}
