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

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// Row 12 (#2423) acceptance "Unique": a duplicate account key thumbprint is
// refused, and the refused account is not left behind.
func TestQRDBFactory_DuplicateAccountKeyRefused(t *testing.T) {
	f, _ := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	ctx := context.Background()
	create := creatorOf(t, dao).Create

	if err := create(ctx, &trustedca.ACMEAccountEntity{ID: 1, Key: "jwk-a"}); err != nil {
		t.Fatalf("first create: %v", err)
	}
	err = create(ctx, &trustedca.ACMEAccountEntity{ID: 2, Key: "jwk-a"})
	var dup DuplicateAccountKeyError
	if !errors.As(err, &dup) {
		t.Fatalf("duplicate key create err = %v, want DuplicateAccountKeyError", err)
	}
	if dup.ExistingID != 1 || dup.Thumbprint != accountKeyThumbprint("jwk-a") {
		t.Fatalf("DuplicateAccountKeyError = %+v, want ExistingID 1 and the key's thumbprint", dup)
	}
	if _, err := dao.Get(ctx, 2); err == nil {
		t.Fatal("refused account 2 was left in storage")
	}
	if err := create(ctx, &trustedca.ACMEAccountEntity{ID: 3, Key: "jwk-b"}); err != nil {
		t.Fatalf("other key create: %v", err)
	}

	// SaveIfAbsent (the migration's write) is refused the same way.
	_, err = dao.SaveIfAbsent(ctx, &trustedca.ACMEAccountEntity{ID: 4, Key: "jwk-b"})
	if !errors.As(err, &dup) || dup.ExistingID != 3 {
		t.Fatalf("SaveIfAbsent duplicate err = %v, want DuplicateAccountKeyError for account 3", err)
	}

	// Deleting the owner releases the key, even when the caller passes only
	// the ID.
	if err := dao.Delete(ctx, &trustedca.ACMEAccountEntity{ID: 1}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := create(ctx, &trustedca.ACMEAccountEntity{ID: 5, Key: "jwk-a"}); err != nil {
		t.Fatalf("create after owner deleted: %v", err)
	}
}

// Accounts with no key claim nothing, so any number of them may be stored.
func TestQRDBFactory_AccountWithoutKeyClaimsNothing(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	ctx := context.Background()
	for _, id := range []uint64{1, 2} {
		if err := creatorOf(t, dao).Create(ctx, &trustedca.ACMEAccountEntity{ID: id}); err != nil {
			t.Fatalf("create %d: %v", id, err)
		}
	}
	if store.putIfAbsentCalls != 2 {
		t.Fatalf("PutIfAbsent = %d, want 2 (no key claims)", store.putIfAbsentCalls)
	}
}
