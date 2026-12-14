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
	"strconv"
	"strings"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// iamNoIndexServicer is the error the pinned embedded store (go-quicbaas
// sdk/go v0.12.0-alpha) returns when a DAO registers index tags: its
// embedded qrdb transport is built without an IndexServicer, and
// QRDBEmbeddedServicers has no field to supply one.
const iamNoIndexServicer = "IndexServicer must not be nil"

func iamIndexesUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), iamNoIndexServicer)
}

// iamInvitationDAO builds the DAO over store and fails the test when the
// store refuses it (the indexed node store the factory adopts accepts it).
func iamInvitationDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBInvitationDAO {
	t.Helper()
	dao, err := NewQRDBInvitationDAO(store)
	if err != nil {
		t.Fatalf("new qrdb invitation dao: %v", err)
	}
	return dao
}

// The pinned SDK's embedded DataStore() refuses index registration, so the
// factory adopts the node's indexed qrdb store instead: every indexed IAM DAO
// builds on the adopted store and the factory serves all four IAM DAOs. When
// the SDK store stops refusing, this test fails: the adoption in Factory.Start
// can then go.
func TestQRDBIAMIndexes_FactoryAdoptsAnIndexedStore(t *testing.T) {
	f := startRealQRDBFactory(t)

	// The pinned SDK's embedded DataStore() has no IndexServicer: the
	// factory must not adopt it for the indexed IAM types.
	sdkStore, err := f.sdkClient.Client().DataStore()
	if err != nil {
		t.Fatalf("data store: %v", err)
	}
	if _, err := NewQRDBInvitationDAO(sdkStore); !iamIndexesUnsupported(err) {
		t.Errorf("NewQRDBInvitationDAO on the SDK DataStore(): err = %v, want %q; if the SDK registers indexes now, the node-store adoption in Factory.Start can go", err, iamNoIndexServicer)
	}

	if _, err := NewQRDBInvitationDAO(f.kvStore); err != nil {
		t.Fatalf("NewQRDBInvitationDAO on the adopted store: %v", err)
	}
	if _, err := NewQRDBGenericDAO(f.kvStore, entityTypeUser, func() *entities.User { return &entities.User{} }); err != nil {
		t.Fatalf("User DAO on the adopted store: %v", err)
	}
	if _, err := NewQRDBGenericDAO(f.kvStore, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} }); err != nil {
		t.Fatalf("Registration DAO on the adopted store: %v", err)
	}
	for name, get := range map[string]func() (any, error){
		"user":         func() (any, error) { return f.UserDAO() },
		"registration": func() (any, error) { return f.RegistrationDAO() },
		"invitation":   func() (any, error) { return f.InvitationDAO() },
		"webauthn":     func() (any, error) { return f.WebAuthnDAO() },
	} {
		if _, err := get(); err != nil {
			t.Errorf("factory %s DAO: %v", name, err)
		}
	}
}

func iamTaggedDAO[E entities.KeyValueEntity](t *testing.T, store quicbaassdk.QRDBKVStore, entityType string, newEntity func() E) *QRDBGenericDAO[E] {
	t.Helper()
	dao, err := NewQRDBGenericDAO(store, entityType, newEntity)
	if err != nil {
		t.Fatalf("%s dao: %v", entityType, err)
	}
	return dao
}

func iamInvitation(id uint64, tenantID, token, email string, status entities.InvitationStatus, expires time.Time) *entities.Invitation {
	return &entities.Invitation{
		ID:        id,
		Token:     token,
		TenantID:  tenantID,
		Email:     email,
		Role:      "user",
		Status:    status,
		ExpiresAt: expires,
	}
}

func iamSave(t *testing.T, dao *QRDBInvitationDAO, invitations ...*entities.Invitation) {
	t.Helper()
	for _, inv := range invitations {
		if err := dao.Save(context.Background(), inv); err != nil {
			t.Fatalf("save invitation %d: %v", inv.ID, err)
		}
	}
}

func iamIDs(invitations []*entities.Invitation) []uint64 {
	ids := make([]uint64, 0, len(invitations))
	for _, inv := range invitations {
		ids = append(ids, inv.ID)
	}
	return ids
}

func iamEqualIDs(t *testing.T, what string, got []*entities.Invitation, want ...uint64) {
	t.Helper()
	ids := iamIDs(got)
	if len(ids) != len(want) {
		t.Fatalf("%s: got ids %v, want %v", what, ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("%s: got ids %v, want %v", what, ids, want)
		}
	}
}

// A row written at the facade key before the DAO is built is found through
// the Token and Email indexes: building the DAO indexes existing rows.
func TestQRDBInvitationDAO_IndexesRowsWrittenBeforeTheDAO(t *testing.T) {
	store := startRealQRDBStore(t)
	inv := iamInvitation(7, "tenant-a", "tok-before", "Before@Example.com", entities.InvitationStatusPending, time.Now().UTC().Add(time.Hour))
	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mustPut(t, store, entityTypeInvitation+"/"+strconv.FormatUint(inv.ID, 10), string(data))

	dao := iamInvitationDAO(t, store)
	ctx := context.Background()
	got, err := dao.GetByToken(ctx, "tok-before")
	if err != nil {
		t.Fatalf("GetByToken of a row written before the DAO: %v", err)
	}
	if got.ID != 7 {
		t.Fatalf("GetByToken id = %d, want 7", got.ID)
	}
	got, err = dao.GetByEmail(ctx, "tenant-a", "Before@Example.com")
	if err != nil {
		t.Fatalf("GetByEmail of a row written before the DAO: %v", err)
	}
	if got.ID != 7 {
		t.Fatalf("GetByEmail id = %d, want 7", got.ID)
	}
}

func TestQRDBInvitationDAO_NotFoundIsErrNotFoundByIndex(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	ctx := context.Background()
	for field, lookup := range map[string]func(context.Context, string) (*entities.Invitation, error){
		"Token": dao.GetByToken,
		"Email": func(ctx context.Context, email string) (*entities.Invitation, error) {
			return dao.GetByEmail(ctx, "tenant-a", email)
		},
	} {
		_, err := lookup(ctx, "missing")
		var nf ErrNotFoundByIndex
		if !errors.As(err, &nf) {
			t.Fatalf("%s lookup of a missing value: err = %v, want ErrNotFoundByIndex", field, err)
		}
		if nf.EntityType != entityTypeInvitation || nf.IndexField != field || nf.Value != "missing" {
			t.Fatalf("%s lookup: not-found = %+v", field, nf)
		}
	}
}

func TestQRDBInvitationDAO_GetByEmailIgnoresCase(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	iamSave(t, dao, iamInvitation(1, "tenant-a", "tok-1", "Alice@Example.COM", entities.InvitationStatusPending, time.Now().Add(time.Hour)))
	got, err := dao.GetByEmail(context.Background(), "tenant-a", "alice@example.com")
	if err != nil {
		t.Fatalf("GetByEmail lower case: %v", err)
	}
	if got.ID != 1 || got.Email != "Alice@Example.COM" {
		t.Fatalf("GetByEmail = id %d email %q", got.ID, got.Email)
	}
}

// The Email index is not unique: two tenants can invite one address, and one
// tenant can hold an expired and a pending invitation for it. GetByEmail
// answers only with the asking tenant's pending invitation.
func TestQRDBInvitationDAO_GetByEmailStaysInTheTenant(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	ctx := context.Background()
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)
	iamSave(t, dao,
		// One address, two tenants.
		iamInvitation(1, "tenant-b", "tok-b1", "shared@example.com", entities.InvitationStatusPending, future),
		iamInvitation(2, "tenant-a", "tok-a2", "Shared@Example.com", entities.InvitationStatusPending, future),
		// One address, one tenant: expired (by status and by time) and pending.
		iamInvitation(3, "tenant-a", "tok-a3", "twice@example.com", entities.InvitationStatusExpired, past),
		iamInvitation(4, "tenant-a", "tok-a4", "twice@example.com", entities.InvitationStatusPending, past),
		iamInvitation(5, "tenant-a", "tok-a5", "twice@example.com", entities.InvitationStatusPending, future),
		iamInvitation(6, "tenant-a", "tok-a6", "twice@example.com", entities.InvitationStatusAccepted, future),
		// Only another tenant invited this address.
		iamInvitation(7, "tenant-b", "tok-b7", "only-b@example.com", entities.InvitationStatusPending, future),
	)

	for _, tc := range []struct {
		tenant, email string
		want          uint64
	}{
		{"tenant-a", "shared@example.com", 2},
		{"tenant-b", "shared@example.com", 1},
		{"tenant-a", "twice@example.com", 5},
	} {
		got, err := dao.GetByEmail(ctx, tc.tenant, tc.email)
		if err != nil {
			t.Fatalf("GetByEmail(%s, %s): %v", tc.tenant, tc.email, err)
		}
		if got.ID != tc.want || got.TenantID != tc.tenant {
			t.Fatalf("GetByEmail(%s, %s) = id %d tenant %s, want id %d", tc.tenant, tc.email, got.ID, got.TenantID, tc.want)
		}
	}

	for _, tc := range []struct{ tenant, email string }{
		{"tenant-a", "only-b@example.com"},
		{"tenant-b", "twice@example.com"},
		{"tenant-c", "shared@example.com"},
	} {
		got, err := dao.GetByEmail(ctx, tc.tenant, tc.email)
		var nf ErrNotFoundByIndex
		if !errors.As(err, &nf) {
			t.Fatalf("GetByEmail(%s, %s) = %+v, %v; want ErrNotFoundByIndex", tc.tenant, tc.email, got, err)
		}
	}
}

func TestQRDBInvitationDAO_TenantLookupsStayInTheTenant(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	exp := time.Now().Add(time.Hour)
	iamSave(t, dao,
		iamInvitation(3, "tenant-a", "tok-a3", "a3@example.com", entities.InvitationStatusAccepted, exp),
		iamInvitation(1, "tenant-a", "tok-a1", "a1@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(2, "tenant-b", "tok-b2", "b2@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(4, "tenant-a", "tok-a4", "a4@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(5, "tenant-b", "tok-b5", "b5@example.com", entities.InvitationStatusAccepted, exp),
	)
	ctx := context.Background()
	all, err := dao.GetByTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("GetByTenant: %v", err)
	}
	iamEqualIDs(t, "GetByTenant(tenant-a)", all, 1, 3, 4)
	pending, err := dao.GetPendingByTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("GetPendingByTenant: %v", err)
	}
	iamEqualIDs(t, "GetPendingByTenant(tenant-a)", pending, 1, 4)
	none, err := dao.GetByTenant(ctx, "tenant-c")
	if err != nil {
		t.Fatalf("GetByTenant(tenant-c): %v", err)
	}
	iamEqualIDs(t, "GetByTenant(tenant-c)", none)
}

func TestQRDBInvitationDAO_DuplicateTokenIsRefused(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	exp := time.Now().Add(time.Hour)
	iamSave(t, dao, iamInvitation(1, "tenant-a", "tok-dup", "one@example.com", entities.InvitationStatusPending, exp))
	err := dao.Save(context.Background(), iamInvitation(2, "tenant-b", "tok-dup", "two@example.com", entities.InvitationStatusPending, exp))
	if err == nil {
		t.Fatal("a second invitation with the same Token was saved")
	}
	got, err := dao.GetByToken(context.Background(), "tok-dup")
	if err != nil {
		t.Fatalf("GetByToken after the refused save: %v", err)
	}
	if got.ID != 1 {
		t.Fatalf("GetByToken id = %d, want 1", got.ID)
	}
}

func TestQRDBInvitationDAO_SaveLeavesCallerExpiresAtLocation(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	zone := time.FixedZone("UTC+5", 5*60*60)
	exp := time.Now().In(zone).Add(time.Hour)
	inv := iamInvitation(0, "tenant-a", "tok-zone", "zone@example.com", entities.InvitationStatusPending, exp)
	iamSave(t, dao, inv)
	if inv.ExpiresAt.Location() != zone {
		t.Fatalf("Save changed the caller's ExpiresAt location to %v", inv.ExpiresAt.Location())
	}
	if inv.ID == 0 {
		t.Fatal("Save did not copy the assigned ID back to the caller")
	}
	got, err := dao.GetByToken(context.Background(), "tok-zone")
	if err != nil {
		t.Fatalf("GetByToken: %v", err)
	}
	if got.ID != inv.ID {
		t.Fatalf("GetByToken id = %d, want %d", got.ID, inv.ID)
	}
	if got.ExpiresAt.Location() != time.UTC || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("stored ExpiresAt = %v, want %v in UTC", got.ExpiresAt, exp)
	}
}

func TestQRDBInvitationDAO_ExpiredBeforeReturnsOnlyExpiredRows(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	now := time.Date(2026, 12, 5, 10, 30, 15, 500_000_000, time.UTC)
	iamSave(t, dao,
		iamInvitation(1, "tenant-a", "tok-1", "1@example.com", entities.InvitationStatusPending, now.Add(-48*time.Hour)),
		iamInvitation(2, "tenant-a", "tok-2", "2@example.com", entities.InvitationStatusPending, now.Add(time.Hour)),
		// Same second as now, earlier fraction: expired.
		iamInvitation(3, "tenant-b", "tok-3", "3@example.com", entities.InvitationStatusPending, now.Add(-250*time.Millisecond)),
		// Same second as now, later fraction: not expired.
		iamInvitation(4, "tenant-b", "tok-4", "4@example.com", entities.InvitationStatusPending, now.Add(250*time.Millisecond)),
		// Whole second just before now, in another zone: stored as UTC.
		iamInvitation(5, "tenant-b", "tok-5", "5@example.com", entities.InvitationStatusPending, now.Truncate(time.Second).In(time.FixedZone("x", 5*3600))),
		iamInvitation(6, "tenant-a", "tok-6", "6@example.com", entities.InvitationStatusPending, now.Add(400*24*time.Hour)),
	)
	got, err := dao.ExpiredBefore(context.Background(), now)
	if err != nil {
		t.Fatalf("ExpiredBefore: %v", err)
	}
	iamEqualIDs(t, "ExpiredBefore(now)", got, 1, 3, 5)
}

// User and Registration Email indexes are unique and fold case.
func TestQRDBIAMEntities_EmailIsUniqueIgnoringCase(t *testing.T) {
	store := startRealQRDBStore(t)
	ctx := context.Background()

	users := iamTaggedDAO(t, store, entityTypeUser, func() *entities.User { return &entities.User{} })
	if err := users.Save(ctx, &entities.User{ID: 1, TenantID: "tenant-a", Email: "Bob@Example.com"}); err != nil {
		t.Fatalf("save user 1: %v", err)
	}
	if err := users.Save(ctx, &entities.User{ID: 2, TenantID: "tenant-b", Email: "bob@example.COM"}); err == nil {
		t.Fatal("a second user with the same Email in another case was saved")
	}

	regs := iamTaggedDAO(t, store, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} })
	if err := regs.Save(ctx, &entities.Registration{ID: 1, Email: "Carol@Example.com"}); err != nil {
		t.Fatalf("save registration 1: %v", err)
	}
	if err := regs.Save(ctx, &entities.Registration{ID: 2, Email: "CAROL@example.com"}); err == nil {
		t.Fatal("a second registration with the same Email in another case was saved")
	}
}

// TestQRDBIAMEntities_EmailIndexesAreScopedByEntityType registers every IAM
// DAO on one store and saves a user, a registration and two tenants'
// invitations to one address: each type's Email index is its own, so no
// save is refused by another type's unique index.
func TestQRDBIAMEntities_EmailIndexesAreScopedByEntityType(t *testing.T) {
	store := startRealQRDBStore(t)
	ctx := context.Background()

	users := iamTaggedDAO(t, store, entityTypeUser, func() *entities.User { return &entities.User{} })
	regs := iamTaggedDAO(t, store, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} })
	_ = iamTaggedDAO(t, store, entityTypeWebAuthn, func() *entities.Blob { return &entities.Blob{} })
	invs := iamInvitationDAO(t, store)

	if err := users.Save(ctx, &entities.User{ID: 1, TenantID: "tenant-a", Email: "same@example.com"}); err != nil {
		t.Fatalf("save user: %v", err)
	}
	if err := regs.Save(ctx, &entities.Registration{ID: 1, Email: "same@example.com"}); err != nil {
		t.Fatalf("save registration: %v", err)
	}
	future := time.Now().Add(time.Hour)
	iamSave(t, invs,
		iamInvitation(1, "tenant-a", "tok-a1", "same@example.com", entities.InvitationStatusPending, future),
		iamInvitation(2, "tenant-b", "tok-b2", "Same@Example.com", entities.InvitationStatusPending, future),
	)
	for _, tc := range []struct {
		tenant string
		want   uint64
	}{{"tenant-a", 1}, {"tenant-b", 2}} {
		got, err := invs.GetByEmail(ctx, tc.tenant, "same@example.com")
		if err != nil {
			t.Fatalf("GetByEmail(%s): %v", tc.tenant, err)
		}
		if got.ID != tc.want || got.TenantID != tc.tenant {
			t.Fatalf("GetByEmail(%s) = id %d tenant %s, want id %d", tc.tenant, got.ID, got.TenantID, tc.want)
		}
	}
}

// startRealQRDBStore returns the store the production factory adopts on the
// embedded server (the node's indexed qrdb store), not a test store.
func startRealQRDBStore(t *testing.T) quicbaassdk.QRDBKVStore {
	t.Helper()
	return startRealQRDBFactory(t).kvStore
}

// startRealQRDBFactory starts a production factory on the embedded server
// and stops it when the test ends.
func startRealQRDBFactory(t *testing.T) *Factory {
	t.Helper()
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("new factory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("start factory: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = f.Stop(stopCtx)
	})
	return f
}

func mustPut(t *testing.T, store quicbaassdk.QRDBKVStore, key, value string) {
	t.Helper()
	if err := store.Put(context.Background(), key, []byte(value)); err != nil {
		t.Fatalf("put %q: %v", key, err)
	}
}
