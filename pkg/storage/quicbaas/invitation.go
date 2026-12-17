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
	"fmt"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/internal/invitationtx"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

const entityTypeInvitation = "Invitation"

// The service reaches the DAO's conditional write through invitationtx, so
// it stays off the public datastore.InvitationDAO contract.
func init() {
	invitationtx.Register(func(dao any) (invitationtx.Conditional, bool) {
		d, ok := dao.(*InvitationDAO)
		if !ok {
			return nil, false
		}
		return conditionalInvitationDAO{d}, true
	})
}

// conditionalInvitationDAO adapts the DAO's unexported saveIf.
type conditionalInvitationDAO struct{ d *InvitationDAO }

func (c conditionalInvitationDAO) SaveIf(ctx context.Context, inv *entities.Invitation, cond invitationtx.Condition) error {
	return c.d.saveIf(ctx, inv, cond)
}

// InvitationDAO provides a QuicBaaS-backed implementation of datastore.InvitationDAO.
type InvitationDAO struct {
	*GenericDAO[*entities.Invitation]
}

// NewInvitationDAO creates a new InvitationDAO.
func NewInvitationDAO(storage Storage, logger *logging.Logger, opts ...DAOOption) *InvitationDAO {
	return &InvitationDAO{
		GenericDAO: NewGenericDAO[*entities.Invitation](
			storage,
			entityTypeInvitation,
			func() *entities.Invitation { return &entities.Invitation{} },
			logger,
			opts...,
		),
	}
}

// invitationTransitionLocks serialises SaveIf of one invitation within this
// process: every InvitationDAO the process builds shares it.
var invitationTransitionLocks sync.Map // uint64 -> *sync.Mutex

// invitationTransitionRetry is how long SaveIf waits between attempts to
// claim a record's cluster guard that another process holds.
const invitationTransitionRetry = 20 * time.Millisecond

// invitationTransitionWait bounds how long SaveIf waits for another
// process's transition of the same record when ctx has no earlier deadline.
const invitationTransitionWait = 5 * time.Second

// invitationTransitionKey is the guarded key that holds a record's
// transition among the processes sharing the store.
func invitationTransitionKey(id uint64) string {
	return fmt.Sprintf("gtp/invitation-transition/%d", id)
}

// saveIf saves inv only when cond holds for the record stored under its ID.
// Within the process a per-record mutex orders the callers; across the
// processes sharing the store, the record's guarded key does (the storage's
// PutIfAbsent), so the read, the check and the write are one step.
func (d *InvitationDAO) saveIf(ctx context.Context, inv *entities.Invitation, cond func(current *entities.Invitation) bool) error {
	if inv == nil || inv.ID == 0 {
		return ErrInvalidEntityID{EntityType: d.entityType, Reason: "conditional save needs an invitation ID"}
	}
	if cond == nil {
		return ErrInvalidEntityID{EntityType: d.entityType, Reason: "conditional save needs a condition"}
	}
	lock, _ := invitationTransitionLocks.LoadOrStore(inv.ID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	if guard, ok := d.storage.(GuardedCreator); ok {
		release, err := d.claimTransition(ctx, guard, inv.ID)
		if err != nil {
			return err
		}
		defer release()
	}

	current, err := d.Get(ctx, inv.ID)
	if err != nil {
		var notFound ErrNotFound
		if !errors.As(err, &notFound) {
			return err
		}
		current = nil
	}
	if !cond(current) {
		return invitationtx.ErrConditionFailed
	}
	return d.Save(ctx, inv)
}

// claimTransition takes the record's guarded key, waiting while another
// process holds it, and returns the function that gives it back.
func (d *InvitationDAO) claimTransition(ctx context.Context, guard GuardedCreator, id uint64) (func(), error) {
	key := invitationTransitionKey(id)
	waitCtx, cancel := context.WithTimeout(ctx, invitationTransitionWait)
	defer cancel()
	for {
		claimed, err := guard.PutIfAbsent(waitCtx, key, []byte(time.Now().UTC().Format(time.RFC3339Nano)))
		if err != nil {
			return nil, err
		}
		if claimed {
			return func() {
				if err := guard.ReleaseGuarded(context.WithoutCancel(ctx), key); err != nil {
					d.logger.Error(err, "failed to release an invitation transition", "invitation_id", id)
				}
			}, nil
		}
		select {
		case <-waitCtx.Done():
			return nil, fmt.Errorf("invitation %d is being changed by another process: %w", id, waitCtx.Err())
		case <-time.After(invitationTransitionRetry):
		}
	}
}

// GetByToken retrieves an invitation by its secure token using a secondary index query.
// If no secondary index exists, falls back to scanning all invitations.
func (d *InvitationDAO) GetByToken(ctx context.Context, token string) (*entities.Invitation, error) {
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	// Try secondary index query first
	results, err := d.storage.Query(ctx, entityTypeInvitation, "Token", []byte(token), d.shardID)
	if err != nil {
		// Fall back to scanning all invitations
		return d.getInvitationByTokenScan(ctx, token)
	}

	// If Query returns empty results, fall back to scan
	// This happens when QuicBaaS doesn't have a secondary index on the Token field
	if len(results) == 0 {
		return d.getInvitationByTokenScan(ctx, token)
	}

	var invitation entities.Invitation
	if err := datastore.DecodeEntity(results[0].Data, &invitation); err != nil {
		return nil, ErrDeserializationFailed{EntityType: entityTypeInvitation, Cause: err}
	}

	return &invitation, nil
}

// getInvitationByTokenScan scans all invitations and finds one by token.
// This is a fallback when secondary index query is not available.
func (d *InvitationDAO) getInvitationByTokenScan(ctx context.Context, token string) (*entities.Invitation, error) {
	pageToken := ""

	for {
		svcEntities, nextToken, err := d.storage.List(ctx, entityTypeInvitation, 1000, pageToken, d.shardID)
		if err != nil {
			return nil, err
		}

		for _, entity := range svcEntities {
			var invitation entities.Invitation
			if err := datastore.DecodeEntity(entity.Data, &invitation); err != nil {
				d.logger.Warn("Failed to deserialize invitation", "id", entity.ID, "error", err)
				continue
			}

			if invitation.Token == token {
				return &invitation, nil
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return nil, ErrNotFoundByIndex{EntityType: entityTypeInvitation, IndexField: "Token", Value: token}
}

// GetByEmail retrieves an invitation by email address using a secondary index query.
// If no secondary index exists, falls back to scanning all invitations.
func (d *InvitationDAO) GetByEmail(ctx context.Context, email string) (*entities.Invitation, error) {
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	// Try secondary index query first
	results, err := d.storage.Query(ctx, entityTypeInvitation, "Email", []byte(email), d.shardID)
	if err != nil {
		// Fall back to scanning all invitations
		return d.getInvitationByEmailScan(ctx, email)
	}

	// If Query returns empty results, fall back to scan
	// This happens when QuicBaaS doesn't have a secondary index on the Email field
	if len(results) == 0 {
		return d.getInvitationByEmailScan(ctx, email)
	}

	var invitation entities.Invitation
	if err := datastore.DecodeEntity(results[0].Data, &invitation); err != nil {
		return nil, ErrDeserializationFailed{EntityType: entityTypeInvitation, Cause: err}
	}

	return &invitation, nil
}

// getInvitationByEmailScan scans all invitations and finds one by email.
// This is a fallback when secondary index query is not available.
func (d *InvitationDAO) getInvitationByEmailScan(ctx context.Context, email string) (*entities.Invitation, error) {
	pageToken := ""

	for {
		svcEntities, nextToken, err := d.storage.List(ctx, entityTypeInvitation, 1000, pageToken, d.shardID)
		if err != nil {
			return nil, err
		}

		for _, entity := range svcEntities {
			var invitation entities.Invitation
			if err := datastore.DecodeEntity(entity.Data, &invitation); err != nil {
				d.logger.Warn("Failed to deserialize invitation", "id", entity.ID, "error", err)
				continue
			}

			if invitation.Email == email {
				return &invitation, nil
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return nil, ErrNotFoundByIndex{EntityType: entityTypeInvitation, IndexField: "Email", Value: email}
}

// GetByTenant retrieves all invitations for a tenant.
// This scans all invitations and filters by TenantID.
func (d *InvitationDAO) GetByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	var invitations []*entities.Invitation
	pageToken := ""

	for {
		svcEntities, nextToken, err := d.storage.List(ctx, entityTypeInvitation, 1000, pageToken, d.shardID)
		if err != nil {
			return nil, err
		}

		for _, entity := range svcEntities {
			var invitation entities.Invitation
			if err := datastore.DecodeEntity(entity.Data, &invitation); err != nil {
				d.logger.Warn("Failed to deserialize invitation", "id", entity.ID, "error", err)
				continue
			}

			if invitation.TenantID == tenantID {
				invitations = append(invitations, &invitation)
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return invitations, nil
}

// GetPendingByTenant retrieves all pending invitations for a tenant.
// This scans all invitations and filters by TenantID AND Status=="pending".
func (d *InvitationDAO) GetPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	var invitations []*entities.Invitation
	pageToken := ""

	for {
		svcEntities, nextToken, err := d.storage.List(ctx, entityTypeInvitation, 1000, pageToken, d.shardID)
		if err != nil {
			return nil, err
		}

		for _, entity := range svcEntities {
			var invitation entities.Invitation
			if err := datastore.DecodeEntity(entity.Data, &invitation); err != nil {
				d.logger.Warn("Failed to deserialize invitation", "id", entity.ID, "error", err)
				continue
			}

			if invitation.TenantID == tenantID && invitation.Status == entities.InvitationStatusPending {
				invitations = append(invitations, &invitation)
			}
		}

		if nextToken == "" {
			break
		}
		pageToken = nextToken
	}

	return invitations, nil
}
