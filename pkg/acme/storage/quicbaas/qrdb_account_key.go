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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// accountKeyClaimPrefix is the qrdb key prefix of the account key claims:
// accountKeyClaimPrefix + thumbprint holds the decimal ID of the account that
// owns the key.
const accountKeyClaimPrefix = "acme_account_keys/"

// DuplicateAccountKeyError is returned by the qrdb account DAO when an
// account is created with a key another stored account already holds.
// Nothing is stored for the refused account.
type DuplicateAccountKeyError struct {
	// Thumbprint is the refused key's thumbprint (accountKeyThumbprint).
	Thumbprint string
	// ExistingID is the ID of the account that holds the key.
	ExistingID uint64
}

// Error implements the error interface.
func (e DuplicateAccountKeyError) Error() string {
	return "acme storage: account: key " + e.Thumbprint +
		" is already held by account " + strconv.FormatUint(e.ExistingID, 10)
}

// accountKeyThumbprint is the base64url SHA-256 of the account's stored key.
// The upstream ACMEAccount entity has no Thumbprint field nor index tags, so
// the unique index of row 12 (#2423) is kept here as claim keys taken with
// PutIfAbsent.
func accountKeyThumbprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// accountKeyDAO is the qrdb account DAO: a createOnceDAO whose creates also
// claim the account key's thumbprint, so a key is held by one account only.
//
// Not covered yet: Save (an update) does not move the claim when the key
// changes (RFC 8555 key rollover), and a claim left by a crash between the
// account write and its undo is not reclaimed.
type accountKeyDAO struct {
	*createOnceDAO[*trustedca.ACMEAccountEntity]
	store quicbaassdk.QRDBKVStore
	guard guardedCreator
}

func newAccountKeyDAO(inner trustedca.GenericDAO[*trustedca.ACMEAccountEntity], store quicbaassdk.QRDBKVStore) (*accountKeyDAO, error) {
	guard, ok := store.(guardedCreator)
	if !ok {
		return nil, ErrGuardedCreateUnavailable
	}
	return &accountKeyDAO{
		createOnceDAO: newCreateOnceDAO(inner, "account"),
		store:         store,
		guard:         guard,
	}, nil
}

// Create stores the account through SaveIfAbsent: ACMECreateConflictError
// when its ID is taken, DuplicateAccountKeyError when its key is.
func (d *accountKeyDAO) Create(ctx context.Context, account *trustedca.ACMEAccountEntity) error {
	stored, err := d.SaveIfAbsent(ctx, account)
	if err != nil {
		return err
	}
	if !stored {
		return ACMECreateConflictError{EntityType: "account", ID: account.EntityID()}
	}
	return nil
}

// SaveIfAbsent stores the account when its ID is free, then claims its key.
// When the key is held by another account the account write is undone and
// DuplicateAccountKeyError returned. An account already stored is left as
// it is (stored=false, no claim check), so a migration rerun changes nothing.
func (d *accountKeyDAO) SaveIfAbsent(ctx context.Context, account *trustedca.ACMEAccountEntity) (bool, error) {
	stored, err := d.createOnceDAO.SaveIfAbsent(ctx, account)
	if err != nil || !stored || account.Key == "" {
		return stored, err
	}
	thumbprint := accountKeyThumbprint(account.Key)
	claimKey := accountKeyClaimPrefix + thumbprint
	owner := []byte(strconv.FormatUint(account.ID, 10))
	claimed, claimErr := d.guard.PutIfAbsent(ctx, claimKey, owner)
	if claimErr == nil && claimed {
		return true, nil
	}
	if claimErr != nil {
		// The claim's outcome is unknown: drop it if it is ours, and the account.
		_, releaseErr := d.guard.CompareAndDelete(ctx, claimKey, owner)
		return false, errors.Join(claimErr, releaseErr, d.createOnceDAO.Delete(ctx, account))
	}
	if err := d.createOnceDAO.Delete(ctx, account); err != nil {
		return false, err
	}
	holder, err := d.store.Get(ctx, claimKey)
	if err != nil {
		return false, err
	}
	existingID, _ := strconv.ParseUint(string(holder), 10, 64)
	return false, DuplicateAccountKeyError{Thumbprint: thumbprint, ExistingID: existingID}
}

// Delete removes the account and releases its key claim. The key is read
// from the stored account, so a caller may pass an entity with the ID only.
func (d *accountKeyDAO) Delete(ctx context.Context, account *trustedca.ACMEAccountEntity) error {
	stored, getErr := d.createOnceDAO.Get(ctx, account.EntityID())
	if err := d.createOnceDAO.Delete(ctx, account); err != nil {
		return err
	}
	if getErr != nil || stored == nil || stored.Key == "" {
		return nil
	}
	owner := []byte(strconv.FormatUint(stored.ID, 10))
	_, err := d.guard.CompareAndDelete(ctx, accountKeyClaimPrefix+accountKeyThumbprint(stored.Key), owner)
	return err
}
