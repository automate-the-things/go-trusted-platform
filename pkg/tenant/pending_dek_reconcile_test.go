package tenant

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// lostResponseIAM commits the IAM delete and then reports a failure, as a
// delete whose response was lost would; afterGet is the IAM read error
// installed once the delete has committed.
type lostResponseIAM struct {
	*pendingCheckIAM
	afterGet error
}

func (l *lostResponseIAM) Delete(ctx context.Context, tenantID string) error {
	if err := l.pendingCheckIAM.Delete(ctx, tenantID); err != nil {
		return err
	}
	l.getErr = l.afterGet
	return sdkerrors.NewUnavailable("tenant.delete", "connection reset")
}

// failingAddStore refuses to record a pending DEK cleanup.
type failingAddStore struct {
	PendingDEKCleanupStore
	addErr error
}

func (f *failingAddStore) Add(ctx context.Context, tenantID string) error {
	return f.addErr
}

// absentKeyDEK reports a key the service no longer holds: its delete fails
// with deleteErr and its status lookup with statusErr.
type absentKeyDEK struct {
	*mockDEKClient
	deleteErr error
	statusErr error
}

func (a *absentKeyDEK) DeleteTenantDEK(ctx context.Context, req *DeleteTenantDEKRequest) (*DeleteTenantDEKResponse, error) {
	return nil, a.deleteErr
}

func (a *absentKeyDEK) TenantDEKStatus(ctx context.Context, req *TenantDEKStatusRequest) (*TenantDEKStatusResponse, error) {
	if a.statusErr != nil {
		return nil, a.statusErr
	}
	return a.mockDEKClient.TenantDEKStatus(ctx, req)
}

func newReconcileManager(t *testing.T, iamClient iam.TenantClient, roles *mockIAMClient, dek TenantDEKClient, store PendingDEKCleanupStore) *Manager {
	t.Helper()
	cfg := &ManagerConfig{
		IAMTenantClient:   iamClient,
		IAMRoleClient:     roles,
		DEKClient:         dek,
		PendingDEKCleanup: store,
		Config:            DefaultConfig(),
		Logger:            newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = true
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

func TestDeleteTenant_AmbiguousIAMDeleteKeepsPendingRecord(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	inner := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	iamClient := &lostResponseIAM{pendingCheckIAM: inner, afterGet: sdkerrors.NewUnavailable("tenant.get", "iam down")}
	dek := newMockDEKClient()
	m := newReconcileManager(t, iamClient, inner.mockIAMClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "lost-response"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err == nil {
		t.Fatal("DeleteTenant with a lost IAM delete response: want an error")
	}
	if pending, _ := store.Has(ctx, entity.ID); !pending {
		t.Fatal("an ambiguous IAM delete error dropped the pending DEK cleanup record")
	}
	if _, ok := dek.deks[entity.ID]; !ok {
		t.Fatal("the DEK went before IAM confirmed the tenant gone")
	}

	// IAM answers again: the recorded cleanup reconciles with it.
	inner.getErr = nil
	if err := m.RetryPendingDEKCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingDEKCleanup: %v", err)
	}
	if _, ok := dek.deks[entity.ID]; ok {
		t.Fatal("the DEK of a tenant IAM deleted survived the retry")
	}
	if pending, _ := store.Has(ctx, entity.ID); pending {
		t.Fatal("the pending record survived the finished cleanup")
	}
	// IAM confirmed the delete: the cached deleting entity goes with it.
	var nf ErrTenantNotFound
	if got, err := m.GetTenant(ctx, entity.ID); !errors.As(err, &nf) {
		t.Fatalf("GetTenant after recovery = %+v, %v; want ErrTenantNotFound", got, err)
	}
	if got, err := m.GetTenantByName(ctx, "lost-response"); !errors.As(err, &nf) {
		t.Fatalf("GetTenantByName after recovery = %+v, %v; want ErrTenantNotFound", got, err)
	}
}

func TestDeleteTenant_LostIAMDeleteResponseFinishesWhenIAMConfirmsGone(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	inner := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	iamClient := &lostResponseIAM{pendingCheckIAM: inner}
	dek := newMockDEKClient()
	m := newReconcileManager(t, iamClient, inner.mockIAMClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "committed"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("DeleteTenant after IAM confirms the delete: %v", err)
	}
	if _, ok := dek.deks[entity.ID]; ok {
		t.Fatal("the DEK of a tenant IAM deleted survived")
	}
	if pending, _ := store.Has(ctx, entity.ID); pending {
		t.Fatal("the pending record survived the finished cleanup")
	}
}

func TestDeleteTenant_PendingRecordFailureRestoresTenantState(t *testing.T) {
	ctx := context.Background()
	store := &failingAddStore{PendingDEKCleanupStore: NewMemoryPendingDEKCleanupStore(), addErr: errors.New("disk full")}
	inner := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newReconcileManager(t, inner, inner.mockIAMClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "unrecorded"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	before, err := m.GetTenant(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetTenant: %v", err)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err == nil {
		t.Fatal("DeleteTenant with a failing pending record store: want an error")
	}
	after, err := m.GetTenant(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetTenant after the refused delete: %v", err)
	}
	if after.State != before.State || after.State == StateDeleting {
		t.Fatalf("tenant state after a failed pending record = %v, want %v", after.State, before.State)
	}
	if _, ok := dek.deks[entity.ID]; !ok {
		t.Fatal("the DEK went although the delete never started")
	}
}

func TestRetryPendingDEKCleanup_AbsentKeyCompletesCleanup(t *testing.T) {
	cases := []struct {
		name      string
		deleteErr error
		statusErr error
		wantDone  bool
	}{
		{name: "delete not found", deleteErr: sdkerrors.NewNotFound("dek", "key not found"), wantDone: true},
		{name: "not deleted, status not found", deleteErr: ErrDEKOperationFailed{Operation: "delete"}, statusErr: sdkerrors.NewNotFound("dek", "key not found"), wantDone: true},
		{name: "not deleted, key still present", deleteErr: ErrDEKOperationFailed{Operation: "delete"}},
		{name: "key service down", deleteErr: sdkerrors.NewUnavailable("dek.delete", "down"), statusErr: sdkerrors.NewUnavailable("dek.status", "down")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := NewMemoryPendingDEKCleanupStore()
			inner := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
			dek := &absentKeyDEK{mockDEKClient: newMockDEKClient(), deleteErr: tc.deleteErr, statusErr: tc.statusErr}
			m := newReconcileManager(t, inner, inner.mockIAMClient, dek, store)

			entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "absent-key"})
			if err != nil {
				t.Fatalf("CreateTenant: %v", err)
			}
			err = m.DeleteTenant(ctx, entity.ID)
			pending, _ := store.Has(ctx, entity.ID)
			if tc.wantDone {
				if err != nil {
					t.Fatalf("DeleteTenant with the key already gone: %v", err)
				}
				if pending {
					t.Fatal("a confirmed absent key left the cleanup pending")
				}
				return
			}
			if !errors.Is(err, ErrDEKCleanupPending) {
				t.Fatalf("DeleteTenant: err = %v, want ErrDEKCleanupPending", err)
			}
			if !pending {
				t.Fatal("an unconfirmed key delete dropped the pending record")
			}
			if err := m.RetryPendingDEKCleanup(ctx); !errors.Is(err, ErrDEKCleanupPending) {
				t.Fatalf("RetryPendingDEKCleanup: err = %v, want ErrDEKCleanupPending", err)
			}
			if pending, _ := store.Has(ctx, entity.ID); !pending {
				t.Fatal("a failed retry dropped the pending record")
			}
		})
	}
}

// failingHasStore fails every lookup.
type failingHasStore struct{ PendingDEKCleanupStore }

func (failingHasStore) Has(context.Context, string) (bool, error) {
	return false, errors.New("pending store unreadable")
}

func TestDeleteTenant_UnreadablePendingStoreIsAStorageFailure(t *testing.T) {
	ctx := context.Background()
	iamClient := newMockIAMClient()
	store := failingHasStore{NewMemoryPendingDEKCleanupStore()}
	m := newReconcileManager(t, iamClient, iamClient, newMockDEKClient(), store)

	// IAM already removed the tenant; the store cannot say whether its key
	// still owes a cleanup, so the retry is no "not found".
	err := m.DeleteTenant(ctx, "gone-tenant")
	var nf ErrTenantNotFound
	if errors.As(err, &nf) {
		t.Fatalf("DeleteTenant = %v; an unreadable pending store must not read as not found", err)
	}
	var sf ErrStorageFailed
	if !errors.As(err, &sf) {
		t.Fatalf("DeleteTenant = %v, want ErrStorageFailed", err)
	}
}
