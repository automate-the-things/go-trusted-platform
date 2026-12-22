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
	"fmt"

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

func (c conditionalInvitationDAO) DeleteIf(ctx context.Context, inv *entities.Invitation, cond invitationtx.Condition) error {
	return c.d.deleteIf(ctx, inv, cond)
}

// InvitationDAO provides a QuicBaaS-backed implementation of datastore.InvitationDAO.
type InvitationDAO struct {
	*GenericDAO[*entities.Invitation]
}

// Get returns the invitation with the given ID. A miss is ErrNotFound
// joined with datastore.ErrRecordNotFound, the store-neutral not-found the
// invitation service tests for, as the qrdb DAO reports it
// (qrdbNotFoundError); other quicbaas misses keep their own type only.
func (d *InvitationDAO) Get(ctx context.Context, id uint64) (*entities.Invitation, error) {
	inv, err := d.GenericDAO.Get(ctx, id)
	if err != nil && (errors.As(err, new(ErrNotFound)) || IsNotFound(err)) {
		return nil, errors.Join(err, datastore.ErrRecordNotFound)
	}
	return inv, err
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

// invitationSwapAttempts bounds how often saveIf rereads a record that
// another writer changed between its read and its swap.
const invitationSwapAttempts = 8

// saveIf saves inv only when cond holds for the record stored under its ID.
// The write is a compare-and-swap on the record's stored bytes (its absence
// when none is stored), so among every caller sharing the store two
// transitions of one record never both apply to the same state. A storage
// without an atomic swap refuses with invitationtx.ErrUnsupported; nothing
// is locked or guarded across calls.
func (d *InvitationDAO) saveIf(ctx context.Context, inv *entities.Invitation, cond func(current *entities.Invitation) bool) error {
	if inv == nil || inv.ID == 0 {
		return ErrInvalidEntityID{EntityType: d.entityType, Reason: "conditional save needs an invitation ID"}
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return ErrSerializationFailed{EntityType: d.entityType, Cause: err}
	}
	return d.swapIf(ctx, "SaveIf", inv.ID, cond, data)
}

// deleteIf deletes inv only when cond holds for the record stored under its
// ID, as one compare-and-delete on the record's stored bytes. A record
// already gone reaches cond as nil.
func (d *InvitationDAO) deleteIf(ctx context.Context, inv *entities.Invitation, cond func(current *entities.Invitation) bool) error {
	if inv == nil || inv.ID == 0 {
		return ErrInvalidEntityID{EntityType: d.entityType, Reason: "conditional delete needs an invitation ID"}
	}
	return d.swapIf(ctx, "DeleteIf", inv.ID, cond, nil)
}

// swapIf replaces the record stored under id with data, or deletes it when
// data is nil, only while cond holds for it: a compare-and-swap on the
// record's stored bytes (its absence when none is stored), retried when
// another writer changed the record between the read and the swap.
func (d *InvitationDAO) swapIf(ctx context.Context, op string, id uint64, cond func(current *entities.Invitation) bool, data []byte) error {
	if cond == nil {
		return ErrInvalidEntityID{EntityType: d.entityType, Reason: "conditional " + op + " needs a condition"}
	}
	swapper, ok := d.storage.(recordSwapper)
	if !ok {
		return fmt.Errorf("%w: %T", invitationtx.ErrUnsupported, d.storage)
	}
	if err := d.checkContext(ctx, op); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout)
	defer cancel()

	for attempt := 0; attempt < invitationSwapAttempts; attempt++ {
		stored, found, err := d.storage.Get(ctx, d.entityType, id, d.shardID)
		if err != nil {
			return err
		}
		var current *entities.Invitation
		var expected []byte
		if found {
			current = &entities.Invitation{}
			if err := datastore.DecodeEntity(stored, current); err != nil {
				return ErrDeserializationFailed{EntityType: d.entityType, Cause: err}
			}
			expected = append([]byte{}, stored...)
		}
		if !cond(current) {
			return invitationtx.ErrConditionFailed
		}
		if data == nil && expected == nil {
			// Nothing is stored and cond allows that: already deleted.
			return nil
		}
		swapped, err := swapper.swapRecord(ctx, d.entityType, id, d.shardID, expected, data)
		if errors.Is(err, errRecordSwapUnsupported) {
			return fmt.Errorf("%w: %v", invitationtx.ErrUnsupported, err)
		}
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return fmt.Errorf("invitation %d kept changing under a conditional write after %d attempts", id, invitationSwapAttempts)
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
