package quicbaas

import (
	"context"
	"errors"
	"fmt"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// qrdbBackfillPageSize is the raw-KV List page size the backfill reads with.
const qrdbBackfillPageSize = 100

// backfillQRDBStore copies the user, registration, invitation and WebAuthn
// records written to the raw KV store before the qrdb store was adopted into
// their qrdb keys, through the qrdb DAOs so their indexes are built. A record
// already at its qrdb key is never overwritten, so running it again is safe.
// Any error is returned: a partial backfill must fail Start.
func backfillQRDBStore(ctx context.Context, raw Storage, store quicbaassdk.QRDBKVStore) error {
	if raw == nil {
		return fmt.Errorf("qrdb backfill: raw storage cannot be nil")
	}
	if err := backfillQRDBType(ctx, raw, store, entityTypeUser, func() *entities.User { return entities.NewUser("") }); err != nil {
		return err
	}
	if err := backfillQRDBType(ctx, raw, store, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} }); err != nil {
		return err
	}
	if err := backfillQRDBType(ctx, raw, store, entityTypeInvitation, func() *entities.Invitation { return &entities.Invitation{} }); err != nil {
		return err
	}
	return backfillQRDBType(ctx, raw, store, entityTypeWebAuthn, func() *entities.Blob { return &entities.Blob{} })
}

func backfillQRDBType[E entities.KeyValueEntity](ctx context.Context, raw Storage, store quicbaassdk.QRDBKVStore, entityType string, newEntity func() E) error {
	// The DAO, and with it the type's qrdb indexes, is created only when there
	// is a raw record to copy: the engine checks a unique index on every save
	// to the store once it is registered (a User Email index refuses an
	// Invitation that shares an address), so an empty backfill must not
	// register indexes the store's owner never asked for.
	var dao *QRDBGenericDAO[E]
	token := ""
	for {
		rows, next, err := raw.List(ctx, entityType, qrdbBackfillPageSize, token, 0)
		if err != nil {
			return fmt.Errorf("qrdb backfill %s: list raw records: %w", entityType, err)
		}
		for _, row := range rows {
			if row == nil {
				continue
			}
			if dao == nil {
				if dao, err = NewQRDBGenericDAO(store, entityType, newEntity); err != nil {
					return fmt.Errorf("qrdb backfill %s: %w", entityType, err)
				}
			}
			_, err := dao.Get(ctx, row.ID)
			if err == nil {
				continue // already at its qrdb key: never overwrite
			}
			if !errors.Is(err, datastore.ErrRecordNotFound) {
				return fmt.Errorf("qrdb backfill %s %d: read qrdb key: %w", entityType, row.ID, err)
			}
			entity := newEntity()
			if err := datastore.DecodeEntity(row.Data, entity); err != nil {
				return fmt.Errorf("qrdb backfill %s %d: decode raw record: %w", entityType, row.ID, err)
			}
			entity.SetEntityID(row.ID)
			if err := dao.Save(ctx, entity); err != nil {
				return fmt.Errorf("qrdb backfill %s %d: save: %w", entityType, row.ID, err)
			}
		}
		if next == "" {
			return nil
		}
		if next == token {
			return fmt.Errorf("qrdb backfill %s: raw list returned the same page token %q", entityType, next)
		}
		token = next
	}
}
