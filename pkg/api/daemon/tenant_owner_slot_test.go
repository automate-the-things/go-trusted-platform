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

package daemon

import (
	"context"
	"log/slog"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// memDAO is a keyed in-memory store shared by every service built on it, as
// daemons share their datastore: Save writes one record per id.
type memDAO[E datastore.Entity] struct {
	mu   sync.Mutex
	rows map[uint64]E
}

func newMemDAO[E datastore.Entity]() *memDAO[E] { return &memDAO[E]{rows: map[uint64]E{}} }

func (m *memDAO[E]) Save(_ context.Context, e E) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[e.EntityID()] = e
	return nil
}

func (m *memDAO[E]) Get(_ context.Context, id uint64) (E, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.rows[id]
	if !ok {
		return e, datastore.ErrRecordNotFound
	}
	return e, nil
}

func (m *memDAO[E]) Delete(_ context.Context, e E) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, e.EntityID())
	return nil
}

func (m *memDAO[E]) Count(context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rows), nil
}

func (m *memDAO[E]) all() []E {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]uint64, 0, len(m.rows))
	for id := range m.rows {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]E, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.rows[id])
	}
	return out
}

func (m *memDAO[E]) Page(_ context.Context, q datastore.PageQuery) (datastore.PageResult[E], error) {
	return datastore.PageResult[E]{Entities: m.all(), Page: 1, PageSize: q.PageSize}, nil
}

func (m *memDAO[E]) ForEachPage(ctx context.Context, q datastore.PageQuery, fn datastore.PagerFunc[E]) error {
	page, _ := m.Page(ctx, q)
	return fn(page)
}

// memInvitationDAO finds by token the way the store's scan does: the record
// that holds the token now.
type memInvitationDAO struct{ *memDAO[*entities.Invitation] }

func (m memInvitationDAO) GetByToken(_ context.Context, token string) (*entities.Invitation, error) {
	for _, inv := range m.all() {
		if inv.Token == token {
			copied := *inv
			return &copied, nil
		}
	}
	return nil, datastore.ErrRecordNotFound
}

func (m memInvitationDAO) GetByEmail(_ context.Context, email string) (*entities.Invitation, error) {
	for _, inv := range m.all() {
		if inv.Email == email {
			return inv, nil
		}
	}
	return nil, datastore.ErrRecordNotFound
}

func (m memInvitationDAO) GetByTenant(_ context.Context, tenantID string) ([]*entities.Invitation, error) {
	var out []*entities.Invitation
	for _, inv := range m.all() {
		if inv.TenantID == tenantID {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (m memInvitationDAO) GetPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	all, _ := m.GetByTenant(ctx, tenantID)
	var out []*entities.Invitation
	for _, inv := range all {
		if inv.IsPending() {
			out = append(out, inv)
		}
	}
	return out, nil
}

type memUserDAO struct{ *memDAO[*entities.User] }

// sharedOwnerStore is one datastore that several daemons' invitation
// services use.
type sharedOwnerStore struct {
	invitations memInvitationDAO
	users       memUserDAO
}

func newSharedOwnerStore() *sharedOwnerStore {
	return &sharedOwnerStore{
		invitations: memInvitationDAO{newMemDAO[*entities.Invitation]()},
		users:       memUserDAO{newMemDAO[*entities.User]()},
	}
}

func (st *sharedOwnerStore) service() *platformservice.InvitationService {
	return platformservice.NewInvitationService(logging.NewLogger(slog.LevelWarn, os.Stderr), st.invitations, st.users)
}

// redeemable reports whether token still opens a pending owner invitation.
func redeemable(t *testing.T, svc *platformservice.InvitationService, token string) bool {
	t.Helper()
	inv, err := svc.GetByToken(context.Background(), token)
	return err == nil && inv.IsPending() && inv.CanAccept(time.Now())
}

func createOwnerInvitation(t *testing.T, s *TenantGRPCServer, tenantID, email string) (*platformv1.Invitation, error) {
	t.Helper()
	resp, err := s.CreateInitialAdminInvitation(systemAdminCallerContext("42"),
		&platformv1.CreateInitialAdminInvitationRequest{TenantId: tenantID, Email: email})
	if err != nil {
		return nil, err
	}
	return resp.GetInvitation(), nil
}

// TestOwnerInvitation_ReissueReplacesTheUndeliveredToken: when a committed
// invitation's token never reached the system admin, issuing again succeeds,
// returns a new token, and the old one no longer redeems.
func TestOwnerInvitation_ReissueReplacesTheUndeliveredToken(t *testing.T) {
	st := newSharedOwnerStore()
	svc := st.service()
	s := newInitialAdminServer(svc)
	tenantID := initialAdminTenantID(s)

	lost, err := createOwnerInvitation(t, s, tenantID, "owner@example.com")
	if err != nil {
		t.Fatalf("first issue: %v", err)
	}
	again, err := createOwnerInvitation(t, s, tenantID, "owner@example.com")
	if err != nil {
		t.Fatalf("re-issue after a committed creation: %v", err)
	}
	if again.GetToken() == "" || again.GetToken() == lost.GetToken() {
		t.Fatalf("re-issue returned token %q, want a new one", again.GetToken())
	}
	if redeemable(t, svc, lost.GetToken()) {
		t.Fatalf("the undelivered token still redeems after the re-issue")
	}
	if !redeemable(t, svc, again.GetToken()) {
		t.Fatalf("the re-issued token does not redeem")
	}
	if n, _ := st.invitations.Count(context.Background()); n != 1 {
		t.Fatalf("store holds %d owner invitations, want 1", n)
	}
}

// TestOwnerInvitation_TwoServersOneStoreLeaveOneToken: two daemons sharing a
// store issue the same tenant's owner invitation at once; one token redeems.
func TestOwnerInvitation_TwoServersOneStoreLeaveOneToken(t *testing.T) {
	st := newSharedOwnerStore()
	a := newInitialAdminServer(st.service())
	tenantID := initialAdminTenantID(a)
	b := NewTenantGRPCServer()
	b.SetSystemTenant(initialAdminSystemTenant)
	b.SetManager(a.manager)
	b.SetInitialAdminInviter(st.service())
	b.SetPermissionDecider(&fakePermissions{allow: true})

	var wg sync.WaitGroup
	tokens := make([]string, 2)
	for i, s := range []*TenantGRPCServer{a, b} {
		wg.Add(1)
		go func(i int, s *TenantGRPCServer) {
			defer wg.Done()
			inv, err := createOwnerInvitation(t, s, tenantID, "owner@example.com")
			if err != nil {
				t.Errorf("server %d: %v", i, err)
				return
			}
			tokens[i] = inv.GetToken()
		}(i, s)
	}
	wg.Wait()

	svc := st.service()
	live := 0
	for _, tok := range tokens {
		if tok != "" && redeemable(t, svc, tok) {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("%d owner tokens redeem, want exactly 1", live)
	}
}

// TestOwnerInvitation_OwnershipIsTheTenantsUsers: a tenant whose owner
// registered without an invitation is refused; a tenant whose owner
// invitation was marked accepted but holds no owner user is not.
func TestOwnerInvitation_OwnershipIsTheTenantsUsers(t *testing.T) {
	t.Run("registered owner, no invitation", func(t *testing.T) {
		st := newSharedOwnerStore()
		s := newInitialAdminServer(st.service())
		tenantID := initialAdminTenantID(s)
		_ = st.users.Save(context.Background(), &entities.User{ID: 7, TenantID: tenantID, Email: "first@example.com", IsTenantOwner: true})

		_, err := createOwnerInvitation(t, s, tenantID, "second@example.com")
		if status.Code(err) != codes.AlreadyExists {
			t.Fatalf("code = %v (%v), want AlreadyExists", status.Code(err), err)
		}
	})
	t.Run("self-registered owner (RegisterNewUser)", func(t *testing.T) {
		st := newSharedOwnerStore()
		s := newInitialAdminServer(st.service())
		logger := logging.NewLogger(slog.LevelWarn, os.Stderr)
		users := platformservice.NewTenantUserService(&platformservice.TenantUserServiceConfig{
			Logger:            logger,
			UserService:       platformservice.NewUserService(logger, st.users, nil),
			InvitationService: st.service(),
			TenantManager:     s.manager,
		})
		reg, err := users.RegisterNewUser(context.Background(), &entities.User{ID: 9, Email: "self@example.com"})
		if err != nil {
			t.Fatalf("RegisterNewUser: %v", err)
		}

		_, err = createOwnerInvitation(t, s, reg.Tenant.ID, "second@example.com")
		if status.Code(err) != codes.AlreadyExists {
			t.Fatalf("code = %v (%v), want AlreadyExists for a tenant its registrant owns", status.Code(err), err)
		}
	})
	t.Run("accepted invitation, no owner user", func(t *testing.T) {
		st := newSharedOwnerStore()
		s := newInitialAdminServer(st.service())
		tenantID := initialAdminTenantID(s)
		accepted, err := entities.NewInitialAdminInvitation(tenantID, "first@example.com", "owner", 42, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		accepted.Accept(time.Now())
		_ = st.invitations.Save(context.Background(), accepted)
		// A member who is not the owner does not count either.
		_ = st.users.Save(context.Background(), &entities.User{ID: 8, TenantID: tenantID, Email: "m@example.com"})

		if _, err := createOwnerInvitation(t, s, tenantID, "owner@example.com"); err != nil {
			t.Fatalf("owner invitation for a tenant without an owner: %v", err)
		}
	})
}
