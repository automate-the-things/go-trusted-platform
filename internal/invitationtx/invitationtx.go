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

// Package invitationtx carries the conditional invitation write between the
// storage backend that provides it and the service that needs it, without
// adding it to the public datastore.InvitationDAO contract (#3359).
package invitationtx

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

var (
	// ErrConditionFailed is a conditional write refused because the stored
	// record did not meet its condition; nothing was written.
	ErrConditionFailed = errors.New("invitation: write condition not met")

	// ErrUnsupported is returned for a DAO whose storage has no atomic
	// compare-and-swap: the write is refused rather than made unconditional.
	ErrUnsupported = errors.New("invitation: storage has no atomic conditional write")
)

// Condition decides from the record stored under the invitation's ID, nil
// when none is stored, whether the write may apply.
type Condition = func(current *entities.Invitation) bool

// Conditional is a DAO that saves an invitation only when cond holds for the
// stored record, reading, checking and writing as one step among every
// caller sharing the store. It returns ErrConditionFailed, having written
// nothing, when cond refuses.
type Conditional interface {
	SaveIf(ctx context.Context, inv *entities.Invitation, cond Condition) error
}

// ConditionalDeleter is a DAO that deletes an invitation only when cond holds
// for the stored record, as one step among every caller sharing the store.
// It returns ErrConditionFailed, having deleted nothing, when cond refuses.
type ConditionalDeleter interface {
	DeleteIf(ctx context.Context, inv *entities.Invitation, cond Condition) error
}

// Resolver returns the conditional write of dao, or false when it does not
// recognise dao.
type Resolver func(dao any) (Conditional, bool)

var (
	mu        sync.RWMutex
	resolvers []Resolver
)

// Register adds a resolver; a storage package registers its DAO type at init.
func Register(r Resolver) {
	mu.Lock()
	defer mu.Unlock()
	resolvers = append(resolvers, r)
}

// Supports reports whether dao has the conditional write, directly or
// through a registered resolver: a service built on a dao without it would
// refuse every invitation transition, so its constructor refuses the dao.
func Supports(dao any) bool {
	if dao == nil {
		return false
	}
	if _, ok := dao.(Conditional); ok {
		return true
	}
	mu.RLock()
	rs := resolvers
	mu.RUnlock()
	for _, r := range rs {
		if _, ok := r(dao); ok {
			return true
		}
	}
	return false
}

// SaveIf saves inv through dao's conditional write. A dao that is neither a
// Conditional nor recognised by a registered resolver is refused with
// ErrUnsupported, so a transition is never applied unconditionally.
func SaveIf(ctx context.Context, dao any, inv *entities.Invitation, cond Condition) error {
	if c, ok := dao.(Conditional); ok {
		return c.SaveIf(ctx, inv, cond)
	}
	mu.RLock()
	rs := resolvers
	mu.RUnlock()
	for _, r := range rs {
		if c, ok := r(dao); ok {
			return c.SaveIf(ctx, inv, cond)
		}
	}
	return fmt.Errorf("%w: %T", ErrUnsupported, dao)
}

// DeleteIf deletes inv through dao's conditional delete. A dao with no
// conditional delete, directly or through a registered resolver, is refused
// with ErrUnsupported, so a delete is never applied unconditionally.
func DeleteIf(ctx context.Context, dao any, inv *entities.Invitation, cond Condition) error {
	if c, ok := dao.(ConditionalDeleter); ok {
		return c.DeleteIf(ctx, inv, cond)
	}
	mu.RLock()
	rs := resolvers
	mu.RUnlock()
	for _, r := range rs {
		if c, ok := r(dao); ok {
			if d, ok := c.(ConditionalDeleter); ok {
				return d.DeleteIf(ctx, inv, cond)
			}
		}
	}
	return fmt.Errorf("%w: %T", ErrUnsupported, dao)
}
