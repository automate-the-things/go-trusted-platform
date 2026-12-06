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

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// atomicWriteUnsupportedText is the message of go-qrdb's
// dao.ErrAtomicWriteUnsupported. The sentinel is not re-exported through the
// quicbaas SDK and this package may not import go-qrdb directly, so the
// refusal is recognised by its text.
const atomicWriteUnsupportedText = "dao: underlying store does not support atomic conditional writes"

// ACMECreator is the explicit create path of the account, order and
// authorization DAOs the QRDB factory returns. Create stores the entity only
// when its ID is not stored yet and returns ACMECreateConflictError when it
// is, so a second creator never overwrites the first. Save on the same DAO is
// a plain update and must only be used for entities the caller has read back.
type ACMECreator[E trustedca.DAOEntity] interface {
	Create(ctx context.Context, entity E) error
}

// createOnceDAO wraps a qrdb GenericDAO with an explicit Create that only
// writes through SaveIfAbsent. Save, Get and the rest pass through to the
// qrdb DAO unchanged: the create intent is carried by the call, never guessed
// from whether the ID happens to be stored.
type createOnceDAO[E trustedca.DAOEntity] struct {
	trustedca.GenericDAO[E]
	entityType string
}

var _ ACMECreator[*trustedca.ACMEAccountEntity] = (*createOnceDAO[*trustedca.ACMEAccountEntity])(nil)

func newCreateOnceDAO[E trustedca.DAOEntity](inner trustedca.GenericDAO[E], entityType string) *createOnceDAO[E] {
	return &createOnceDAO[E]{GenericDAO: inner, entityType: entityType}
}

// Create stores the entity through SaveIfAbsent and returns
// ACMECreateConflictError when an entity with its ID is already stored.
// ID 0 is never stored: the qrdb DAO's SaveIfAbsent assigns the ID with the
// DAO's own generator, exactly as its Save does.
func (d *createOnceDAO[E]) Create(ctx context.Context, entity E) error {
	stored, err := d.SaveIfAbsent(ctx, entity)
	if err != nil {
		return err
	}
	if !stored {
		return ACMECreateConflictError{EntityType: d.entityType, ID: entity.EntityID()}
	}
	return nil
}

// SaveIfAbsent passes through to the qrdb DAO, mapping its atomic-write
// refusal to AtomicWriteUnsupportedError.
func (d *createOnceDAO[E]) SaveIfAbsent(ctx context.Context, entity E) (bool, error) {
	stored, err := d.GenericDAO.SaveIfAbsent(ctx, entity)
	if err != nil && err.Error() == atomicWriteUnsupportedText {
		return false, AtomicWriteUnsupportedError{EntityType: d.entityType}
	}
	return stored, err
}
