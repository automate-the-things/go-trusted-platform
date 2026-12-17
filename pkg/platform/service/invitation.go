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

package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/internal/invitationtx"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// DefaultInvitationExpiry is the default duration until an invitation expires.
const DefaultInvitationExpiry = 7 * 24 * time.Hour

// CreateInvitationRequest contains the parameters for creating an invitation.
type CreateInvitationRequest struct {
	TenantID    string
	Email       string
	Role        string
	InvitedByID uint64
	ExpiresIn   time.Duration
}

// InvitationServicer defines the interface for invitation management operations.
//
// CreateInitialAdmin is deliberately NOT a member. Everything that holds an
// InvitationServicer serves tenant-scoped callers -- the gRPC service and MCP
// tool provider in pkg/api/daemon, the WebAuthn handler, TenantUserService --
// and putting owner-minting on this interface would hand that capability to
// every one of them. Ownership is conferred only by a call site that names
// *InvitationService.CreateInitialAdmin directly, which is the same reason it
// is a method rather than a field on CreateInvitationRequest. A consumer that
// legitimately needs it should declare its own one-method interface for it
// (see the method's doc comment for the caller obligation that comes with it).
type InvitationServicer interface {
	// Create creates a new invitation. The redeemer becomes a tenant member
	// with the requested role and does NOT become the tenant owner.
	Create(ctx context.Context, req *CreateInvitationRequest) (*entities.Invitation, error)
	// GetByToken retrieves an invitation by its secure token.
	GetByToken(ctx context.Context, token string) (*entities.Invitation, error)
	// GetByID retrieves an invitation by its ID.
	GetByID(ctx context.Context, id uint64) (*entities.Invitation, error)
	// Accept marks an invitation as accepted.
	Accept(ctx context.Context, token string, userID uint64) error
	// Revoke marks an invitation as revoked.
	Revoke(ctx context.Context, id uint64, revokerID uint64) error
	// ListByTenant returns all invitations for a tenant.
	ListByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error)
	// ListPendingByTenant returns pending invitations for a tenant.
	ListPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error)
	// CleanupExpired marks expired invitations as expired and returns the count cleaned.
	CleanupExpired(ctx context.Context) (int, error)
	// Delete removes an invitation by ID.
	Delete(ctx context.Context, id uint64) error
}

// InvitationService implements InvitationServicer.
type InvitationService struct {
	logger        *logging.Logger
	invitationDAO datastore.InvitationDAO
	userDAO       datastore.UserDAO
	defaultExpiry time.Duration

	// roleLister is the tenant IAM role list Create checks a role against
	// (#1992); nil refuses every Create. CreateInitialAdmin is not checked.
	roleLister InvitationRoleLister

	// clk is the service's view of time. entities.Invitation takes time as a
	// parameter (#311), so this is where the clock is read: once per
	// operation, and the same instant is passed to every entity method that
	// operation calls. Fixed at construction; production always gets
	// realInvitationClock.
	clk invitationClock
}

// invitationClock is the invitation service's entire view of time — one
// method, the same shape as the quota and dampening clocks (#284).
type invitationClock interface {
	Now() time.Time
}

// realInvitationClock is the production clock: the standard library, unmodified.
type realInvitationClock struct{}

// Now returns the current wall-clock time.
func (realInvitationClock) Now() time.Time { return time.Now() }

// NewInvitationService creates a new InvitationService.
//
// It returns the concrete type rather than InvitationServicer because
// CreateInitialAdmin is deliberately not on that interface: a caller handed
// only the interface cannot confer tenant ownership, and a caller that must
// (the system admin's tenant-provisioning flow) holds the concrete service.
// Assigning the result to an InvitationServicer still works everywhere it did.
func NewInvitationService(
	logger *logging.Logger,
	invitationDAO datastore.InvitationDAO,
	userDAO datastore.UserDAO,
) *InvitationService {
	return NewInvitationServiceWithExpiry(logger, invitationDAO, userDAO, DefaultInvitationExpiry)
}

// NewInvitationServiceWithExpiry creates a new InvitationService with custom default expiry.
func NewInvitationServiceWithExpiry(
	logger *logging.Logger,
	invitationDAO datastore.InvitationDAO,
	userDAO datastore.UserDAO,
	defaultExpiry time.Duration,
) *InvitationService {
	if defaultExpiry <= 0 {
		defaultExpiry = DefaultInvitationExpiry
	}
	return &InvitationService{
		logger:        logger,
		invitationDAO: invitationDAO,
		userDAO:       userDAO,
		defaultExpiry: defaultExpiry,
		clk:           realInvitationClock{},
	}
}

// InvitationService satisfies the tenant-scoped interface every transport
// holder consumes; the owner-minting method it additionally carries is
// reachable only through the concrete type.
var _ InvitationServicer = (*InvitationService)(nil)

// invitationFactory builds the entity a create path persists. Create and
// CreateInitialAdmin run identical validation, identical duplicate-email
// checks and a single identical save, and differ ONLY in which constructor
// they name. That is deliberate: the difference between an ordinary
// invitation and one that confers tenant ownership is a choice made by the
// call site, never a value carried in CreateInvitationRequest.
type invitationFactory func(
	tenantID, email, role string,
	invitedByID uint64,
	expiresDuration time.Duration,
	now time.Time) (*entities.Invitation, error)

// Create creates a new invitation for the specified email address.
// The invitation will expire after the specified duration or the default expiry.
// Returns ErrEmailAlreadyRegistered if the email is already registered in the tenant.
//
// The redeemer becomes a tenant member with the requested role and does NOT
// become the tenant owner; CreateInitialAdmin is the only path that does.
func (s *InvitationService) Create(
	ctx context.Context,
	req *CreateInvitationRequest,
) (*entities.Invitation, error) {
	return s.create(ctx, req, entities.NewInvitation, s.checkRoleListed, nil)
}

// SetRoleLister wires the tenant IAM role list Create checks a role
// against (#1992). Without one, Create refuses every invitation.
func (s *InvitationService) SetRoleLister(lister InvitationRoleLister) {
	s.roleLister = lister
}

// checkRoleListed refuses a role the tenant's IAM role list does not hold.
func (s *InvitationService) checkRoleListed(ctx context.Context, tenantID, role string) error {
	if s.roleLister == nil {
		return ErrInvitationRolesUnavailable{TenantID: tenantID}
	}
	if finder, ok := s.roleLister.(InvitationRoleFinder); ok {
		found, err := finder.HasRole(ctx, tenantID, role)
		if err != nil {
			s.logger.Error(err, "failed to look up IAM role for invitation", "tenant_id", tenantID)
			return ErrInvitationRolesUnavailable{TenantID: tenantID, Cause: err}
		}
		if found {
			return nil
		}
		return ErrInvalidInvitation{Reason: fmt.Sprintf("role %q is not an IAM role of the tenant", role)}
	}
	names, err := s.roleLister.RoleNames(ctx, tenantID)
	if err != nil {
		s.logger.Error(err, "failed to list IAM roles for invitation", "tenant_id", tenantID)
		return ErrInvitationRolesUnavailable{TenantID: tenantID, Cause: err}
	}
	for _, name := range names {
		if name == role {
			return nil
		}
	}
	return ErrInvalidInvitation{Reason: fmt.Sprintf("role %q is not an IAM role of the tenant", role)}
}

// InvitationRoleLister names the roles in a tenant's IAM role list (#1992).
type InvitationRoleLister interface {
	RoleNames(ctx context.Context, tenantID string) ([]string, error)
}

// InvitationRoleFinder is an InvitationRoleLister that can also look one role
// up by name. When the lister wired in satisfies it, the invitation role check
// asks HasRole instead of scanning RoleNames, so a tenant whose role list is
// capped at one page still accepts a role past that page (#2427).
type InvitationRoleFinder interface {
	HasRole(ctx context.Context, tenantID, name string) (bool, error)
}

// ErrInvitationRolesUnavailable is returned when the tenant's IAM role list
// cannot be read, so an invitation's role cannot be checked.
type ErrInvitationRolesUnavailable struct {
	TenantID string
	Cause    error
}

func (e ErrInvitationRolesUnavailable) Error() string {
	if e.Cause == nil {
		return fmt.Sprintf("invitation: IAM role list unavailable for tenant %s", e.TenantID)
	}
	return fmt.Sprintf("invitation: IAM role list unavailable for tenant %s: %v", e.TenantID, e.Cause)
}

func (e ErrInvitationRolesUnavailable) Unwrap() error {
	return e.Cause
}

// create is the shared body of Create and CreateInitialAdmin.
func (s *InvitationService) create(
	ctx context.Context,
	req *CreateInvitationRequest,
	newInvitation invitationFactory,
	checkRole func(ctx context.Context, tenantID, role string) error,
	prepare func(ctx context.Context, invitation *entities.Invitation) error,
) (*entities.Invitation, error) {
	if req == nil {
		return nil, ErrInvalidInvitation{Reason: "request cannot be nil"}
	}

	if req.TenantID == "" {
		return nil, ErrInvalidInvitation{Reason: "tenant ID is required"}
	}

	if req.Email == "" {
		return nil, ErrInvalidInvitation{Reason: "email is required"}
	}

	if req.Role == "" {
		return nil, ErrInvalidInvitation{Reason: "role is required"}
	}

	if req.InvitedByID == 0 {
		return nil, ErrInvalidInvitation{Reason: "inviter ID is required"}
	}

	if checkRole != nil {
		if err := checkRole(ctx, req.TenantID, req.Role); err != nil {
			return nil, err
		}
	}

	s.logger.Debug("creating invitation",
		"tenant_id", req.TenantID,
		"email", req.Email,
		"role", req.Role,
		"invited_by", req.InvitedByID,
	)

	// Determine expiry duration
	expiry := req.ExpiresIn
	if expiry <= 0 {
		expiry = s.defaultExpiry
	}

	invitation, err := newInvitation(req.TenantID, req.Email, req.Role, req.InvitedByID, expiry, s.clk.Now())
	if err != nil {
		s.logger.Error(err, "failed to create invitation entity")
		return nil, ErrInvitationSaveFailed{Cause: err}
	}

	// Check if email is already registered in the tenant. A user registered
	// against this very record that never completed it is a stale
	// redemption the new token takes over, not a registered user (#3359).
	exists, err := s.emailExistsInTenant(ctx, req.Email, req.TenantID, invitation.ID)
	if err != nil {
		s.logger.Error(err, "failed to check if email exists in tenant")
		return nil, err
	}
	if exists {
		return nil, ErrEmailAlreadyRegistered{Email: req.Email, TenantID: req.TenantID}
	}

	if prepare != nil {
		if err := prepare(ctx, invitation); err != nil {
			return nil, err
		}
	}

	// One save, so an invitation is never persisted in a state its caller did
	// not ask for. Marking a saved invitation afterwards would leave an
	// ordinary, redeemable invitation behind whenever the second write failed.
	if err := s.saveNew(ctx, invitation); err != nil {
		return nil, err
	}

	s.logger.Info("invitation created",
		"invitation_id", invitation.ID,
		"tenant_id", req.TenantID,
		"email", req.Email,
		"expires_at", invitation.ExpiresAt,
	)

	return invitation, nil
}

// saveNew persists a new invitation. An owner invitation replaces the
// tenant's one record only while that record is not accepted: a reissue that
// read the tenant as ownerless before its owner redeemed the last token
// must not put a pending record over the accepted one (#3359).
func (s *InvitationService) saveNew(ctx context.Context, invitation *entities.Invitation) error {
	if !invitation.InitialAdmin {
		if err := s.invitationDAO.Save(ctx, invitation); err != nil {
			s.logger.Error(err, "failed to save invitation")
			return ErrInvitationSaveFailed{Cause: err}
		}
		return nil
	}
	var readErr error
	err := invitationtx.SaveIf(ctx, s.invitationDAO, invitation, s.ownerSlotOpen(ctx, &readErr))
	if readErr != nil {
		s.logger.Error(readErr, "failed to read whether a user completes the owner invitation")
		return ErrInvitationSaveFailed{Cause: readErr}
	}
	if errors.Is(err, invitationtx.ErrConditionFailed) {
		return errTenantOwnerInvitationAccepted{TenantID: invitation.TenantID}
	}
	if err != nil {
		s.logger.Error(err, "failed to save owner invitation")
		return ErrInvitationSaveFailed{Cause: err}
	}
	return nil
}

// ownerSlotOpen admits an owner invitation over the tenant's record while
// there is none or it does not hold the owner slot (holdsOwnerSlot). A
// failed user read refuses the write and is reported through readErr.
func (s *InvitationService) ownerSlotOpen(ctx context.Context, readErr *error) func(*entities.Invitation) bool {
	return func(current *entities.Invitation) bool {
		if current == nil {
			return true
		}
		held, err := s.holdsOwnerSlot(ctx, current)
		if err != nil {
			*readErr = err
			return false
		}
		return !held
	}
}

// holdsOwnerSlot reports whether an owner record keeps its tenant's owner
// slot: it is accepted and a stored user completes that acceptance
// (completedBy). An acceptance naming a user no stored user completes,
// such as an accept for a user that never registered, does not make the
// tenant owned, so a reissue may replace it (#3359). A record accepted
// before acceptances named their user (AcceptedByID 0) keeps the slot:
// nothing tells whether its redemption completed.
func (s *InvitationService) holdsOwnerSlot(ctx context.Context, inv *entities.Invitation) (bool, error) {
	if inv.Status != entities.InvitationStatusAccepted {
		return false, nil
	}
	if inv.AcceptedByID == 0 {
		return true, nil
	}
	pageQuery := datastore.NewPageQuery()
	pageQuery.PageSize = 100

	var completed bool
	err := s.userDAO.ForEachPage(ctx, pageQuery, func(result datastore.PageResult[*entities.User]) error {
		for _, user := range result.Entities {
			if completedBy(inv, user) {
				completed = true
				return datastore.ErrStopIteration
			}
		}
		return nil
	})
	if err != nil && err != datastore.ErrStopIteration {
		return false, err
	}
	return completed, nil
}

// stillPending admits a transition of inv only from the record it was read
// as: stored, pending and holding the same token. A reissue that replaced
// the token in the meantime, or a concurrent accept, refuses it.
func stillPending(inv *entities.Invitation) func(current *entities.Invitation) bool {
	return func(current *entities.Invitation) bool {
		return current != nil && current.Status == entities.InvitationStatusPending && holdsToken(current, inv.Token)
	}
}


// unacceptedAs is the condition of a delete: the stored record is the one
// that was read (same token, same status) and is not accepted. A record
// already gone allows it.
func unacceptedAs(inv *entities.Invitation) func(current *entities.Invitation) bool {
	token, status := inv.Token, inv.Status
	return func(current *entities.Invitation) bool {
		return current == nil ||
			current.Status != entities.InvitationStatusAccepted &&
				current.Status == status && holdsToken(current, token)
	}
}

// transitionRefused names why a conditional transition of the invitation
// read by token found the stored record changed under it.
func (s *InvitationService) transitionRefused(ctx context.Context, id uint64, token string) error {
	current, err := s.invitationDAO.Get(ctx, id)
	if err != nil {
		if errors.Is(err, datastore.ErrRecordNotFound) {
			return ErrInvitationNotFound{Token: token}
		}
		// A failed read explains nothing about the refusal: it is a
		// storage failure, not a missing invitation (#3359).
		s.logger.Error(err, "failed to re-read an invitation after a refused write", "invitation_id", id)
		return ErrInvitationSaveFailed{Cause: err}
	}
	if !holdsToken(current, token) {
		return ErrInvitationNotFound{Token: token}
	}
	switch current.Status {
	case entities.InvitationStatusAccepted:
		return ErrInvitationAlreadyAccepted{Token: token}
	case entities.InvitationStatusRevoked:
		return ErrInvitationAlreadyRevoked{Token: token}
	case entities.InvitationStatusExpired:
		return ErrInvitationExpired{Token: token}
	default:
		return ErrInvalidInvitationStatus{Status: string(current.Status)}
	}
}

// CreateInitialAdmin creates the invitation that provisions a tenant's FIRST
// administrator. Redeeming it makes the redeemer the tenant owner (#158,
// owner ruling 2026-09-01).
//
// It is a distinct method rather than a flag on CreateInvitationRequest, and
// that is a security property rather than a style choice. If ownership were a
// request field, the REST handler would decode it from the caller's body and
// any tenant administrator able to invite could mint themselves an owner by
// setting it — the same shape as #171, where a caller-supplied value decided
// something the caller should not choose. Keeping it off the request struct
// means a caller cannot ask for it: only a call site that names this method
// can confer ownership, and the ruling says that call site is the system
// admin's tenant-provisioning flow.
//
// CALLER OBLIGATION: this method does not itself check that the caller is the
// system admin — it has no session. The route or command that exposes it MUST
// be restricted to the system tenant. /api/v1/tenants already is, as of #234.
func (s *InvitationService) CreateInitialAdmin(
	ctx context.Context,
	req *CreateInvitationRequest,
) (*entities.Invitation, error) {

	invitation, err := s.create(ctx, req, entities.NewInitialAdminInvitation, nil, s.retireLegacyOwnerInvitations)
	if err != nil {
		return nil, err
	}

	s.logger.Info("initial tenant-admin invitation created",
		"invitation_id", invitation.ID,
		"tenant_id", req.TenantID,
		"email", req.Email,
		"invited_by", req.InvitedByID,
	)
	return invitation, nil
}

// retireLegacyOwnerInvitations revokes the tenant's pending owner
// invitations stored under any id but current's. Before owner invitations
// were keyed by their tenant, each was stored under an id derived from its
// token, so the first re-issue after an upgrade writes a new record and
// would leave the old one, and its token, redeemable. They are revoked
// before the new invitation is saved: a failure leaves no new token and
// fails the issue, never two live owner tokens.
func (s *InvitationService) retireLegacyOwnerInvitations(ctx context.Context, current *entities.Invitation) error {
	pending, err := s.invitationDAO.GetPendingByTenant(ctx, current.TenantID)
	if err != nil {
		s.logger.Error(err, "failed to read the tenant's pending invitations")
		return ErrInvitationSaveFailed{Cause: err}
	}
	now := s.clk.Now()
	for _, old := range pending {
		if old == nil || !old.InitialAdmin || old.ID == current.ID || old.TenantID != current.TenantID {
			continue
		}
		// Revoke only the pending record that was read: a redemption
		// between the read and this write keeps its accepted record, and
		// the tenant then has an owner (#3359).
		read := stillPending(old)
		old.Revoke(now)
		err := invitationtx.SaveIf(ctx, s.invitationDAO, old, read)
		if errors.Is(err, invitationtx.ErrConditionFailed) {
			latest, getErr := s.invitationDAO.Get(ctx, old.ID)
			if getErr != nil {
				if errors.Is(getErr, datastore.ErrRecordNotFound) {
					continue
				}
				s.logger.Error(getErr, "failed to re-read a legacy owner invitation", "invitation_id", old.ID)
				return ErrInvitationSaveFailed{Cause: getErr}
			}
			if latest != nil && latest.Status == entities.InvitationStatusAccepted {
				held, err := s.holdsOwnerSlot(ctx, latest)
				if err != nil {
					return ErrInvitationSaveFailed{Cause: err}
				}
				if held {
					return errTenantOwnerInvitationAccepted{TenantID: current.TenantID}
				}
			}
			continue
		}
		if err != nil {
			s.logger.Error(err, "failed to revoke a legacy owner invitation", "invitation_id", old.ID)
			return ErrInvitationSaveFailed{Cause: err}
		}
		s.logger.Info("legacy owner invitation revoked", "invitation_id", old.ID, "tenant_id", old.TenantID)
	}
	return nil
}

// GetByToken retrieves an invitation by its secure token.
// Returns ErrInvitationExpired if the invitation has expired.
func (s *InvitationService) GetByToken(ctx context.Context, token string) (*entities.Invitation, error) {
	if token == "" {
		return nil, ErrInvalidInvitation{Reason: "token is required"}
	}

	s.logger.Debug("retrieving invitation by token")

	invitation, err := s.invitationDAO.GetByToken(ctx, token)
	if err != nil || !holdsToken(invitation, token) {
		s.logger.Debug("invitation not found by token")
		return nil, ErrInvitationNotFound{Token: token}
	}

	// Check expiration for pending invitations
	if invitation.Status == entities.InvitationStatusPending && invitation.IsExpired(s.clk.Now()) {
		return nil, ErrInvitationExpired{Token: token}
	}

	return invitation, nil
}

// GetByID retrieves an invitation by its ID.
func (s *InvitationService) GetByID(ctx context.Context, id uint64) (*entities.Invitation, error) {
	if id == 0 {
		return nil, ErrInvalidInvitation{Reason: "invitation ID is required"}
	}

	s.logger.Debug("retrieving invitation by ID", "invitation_id", id)

	invitation, err := s.invitationDAO.Get(ctx, id)
	if err != nil {
		s.logger.Debug("invitation not found by ID", "invitation_id", id)
		return nil, ErrInvitationNotFound{ID: id}
	}

	return invitation, nil
}

// Accept marks an invitation as accepted.
// Only pending invitations can be accepted.
// Returns an error if the invitation is expired, already accepted, or revoked.
func (s *InvitationService) Accept(ctx context.Context, token string, userID uint64) error {
	if token == "" {
		return ErrInvalidInvitation{Reason: "token is required"}
	}

	if userID == 0 {
		return ErrInvalidInvitation{Reason: "user ID is required"}
	}

	s.logger.Debug("accepting invitation", "user_id", userID)

	invitation, err := s.invitationDAO.GetByToken(ctx, token)
	if err != nil || !holdsToken(invitation, token) {
		s.logger.Debug("invitation not found for acceptance")
		return ErrInvitationNotFound{Token: token}
	}

	// Check current status
	switch invitation.Status {
	case entities.InvitationStatusAccepted:
		return ErrInvitationAlreadyAccepted{Token: token}
	case entities.InvitationStatusRevoked:
		return ErrInvitationAlreadyRevoked{Token: token}
	case entities.InvitationStatusExpired:
		return ErrInvitationExpired{Token: token}
	case entities.InvitationStatusPending:
		// Continue processing
	default:
		return ErrInvalidInvitationStatus{Status: string(invitation.Status)}
	}

	// Check if invitation is expired
	now := s.clk.Now()
	if invitation.IsExpired(now) {
		invitation.Expire(now)
		// Expire only the record that was read: a reissue that replaced
		// it with a fresh token is not marked expired.
		if saveErr := invitationtx.SaveIf(ctx, s.invitationDAO, invitation, stillPending(invitation)); saveErr != nil {
			s.logger.Error(saveErr, "failed to update expired invitation")
		}
		return ErrInvitationExpired{Token: token}
	}

	// Mark as accepted, only from the pending record that was read: a
	// reissue or another accept in between refuses it (#3359).
	// The accepting user is recorded in the same write, so the record names
	// the one redemption that completed it (completedBy).
	invitation.Accept(now)
	invitation.AcceptedByID = userID

	err = invitationtx.SaveIf(ctx, s.invitationDAO, invitation, stillPending(invitation))
	if errors.Is(err, invitationtx.ErrConditionFailed) {
		return s.transitionRefused(ctx, invitation.ID, token)
	}
	if err != nil {
		s.logger.Error(err, "failed to save accepted invitation")
		return ErrInvitationSaveFailed{Cause: err}
	}

	s.logger.Info("invitation accepted",
		"invitation_id", invitation.ID,
		"tenant_id", invitation.TenantID,
		"email", invitation.Email,
		"user_id", userID,
	)

	return nil
}

// AcceptRegistered accepts the invitation for a user already registered
// against it: the stored user must exist, name this invitation and carry
// its email. The AcceptInvitation RPC accepts only through it, so an
// acceptance always names a user that completes it (#3359).
func (s *InvitationService) AcceptRegistered(ctx context.Context, token string, userID uint64) error {
	if token == "" {
		return ErrInvalidInvitation{Reason: "token is required"}
	}
	if userID == 0 {
		return ErrInvalidInvitation{Reason: "user ID is required"}
	}
	invitation, err := s.invitationDAO.GetByToken(ctx, token)
	if err != nil || !holdsToken(invitation, token) {
		return ErrInvitationNotFound{Token: token}
	}
	user, err := s.registeredUser(ctx, userID)
	if err != nil {
		s.logger.Error(err, "failed to read the accepting user")
		return ErrInvitationSaveFailed{Cause: err}
	}
	if user == nil ||
		user.InvitationID != invitation.ID ||
		user.TenantID != invitation.TenantID ||
		!strings.EqualFold(user.Email, invitation.Email) {
		return ErrInvalidInvitation{Reason: "the user is not registered against this invitation"}
	}
	return s.Accept(ctx, token, userID)
}

// registeredUser returns the stored user with the given ID, or nil when
// there is none. It pages the users rather than reading by ID: a store's
// by-ID miss is not uniformly datastore.ErrRecordNotFound, and a failed
// read must not pass for a missing user.
func (s *InvitationService) registeredUser(ctx context.Context, userID uint64) (*entities.User, error) {
	pageQuery := datastore.NewPageQuery()
	pageQuery.PageSize = 100

	var found *entities.User
	err := s.userDAO.ForEachPage(ctx, pageQuery, func(result datastore.PageResult[*entities.User]) error {
		for _, user := range result.Entities {
			if user != nil && user.ID == userID {
				found = user
				return datastore.ErrStopIteration
			}
		}
		return nil
	})
	if err != nil && err != datastore.ErrStopIteration {
		return nil, err
	}
	return found, nil
}

// Revoke marks an invitation as revoked.
// Only pending invitations can be revoked.
func (s *InvitationService) Revoke(ctx context.Context, id uint64, revokerID uint64) error {
	if id == 0 {
		return ErrInvalidInvitation{Reason: "invitation ID is required"}
	}

	if revokerID == 0 {
		return ErrInvalidInvitation{Reason: "revoker ID is required"}
	}

	s.logger.Debug("revoking invitation", "invitation_id", id, "revoker_id", revokerID)

	invitation, err := s.invitationDAO.Get(ctx, id)
	if err != nil {
		s.logger.Debug("invitation not found for revocation", "invitation_id", id)
		return ErrInvitationNotFound{ID: id}
	}

	// Check current status
	switch invitation.Status {
	case entities.InvitationStatusRevoked:
		return ErrInvitationAlreadyRevoked{ID: id}
	case entities.InvitationStatusAccepted:
		return ErrInvalidInvitation{Reason: "accepted invitations cannot be revoked"}
	case entities.InvitationStatusExpired:
		return ErrInvalidInvitation{Reason: "expired invitations cannot be revoked"}
	case entities.InvitationStatusPending:
		// Continue processing
	default:
		return ErrInvalidInvitationStatus{Status: string(invitation.Status)}
	}

	// Revoke only the pending record that was read: an accept or reissue in
	// between keeps its record (#3359).
	read := stillPending(invitation)
	invitation.Revoke(s.clk.Now())

	err = invitationtx.SaveIf(ctx, s.invitationDAO, invitation, read)
	if errors.Is(err, invitationtx.ErrConditionFailed) {
		return s.transitionRefused(ctx, invitation.ID, invitation.Token)
	}
	if err != nil {
		s.logger.Error(err, "failed to save revoked invitation")
		return ErrInvitationSaveFailed{Cause: err}
	}

	s.logger.Info("invitation revoked", "invitation_id", id, "revoker_id", revokerID)

	return nil
}

// ListByTenant returns all invitations for a tenant.
func (s *InvitationService) ListByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	if tenantID == "" {
		return nil, ErrInvalidInvitation{Reason: "tenant ID is required"}
	}

	s.logger.Debug("listing invitations by tenant", "tenant_id", tenantID)

	invitations, err := s.invitationDAO.GetByTenant(ctx, tenantID)
	if err != nil {
		s.logger.Error(err, "failed to list invitations by tenant")
		return nil, err
	}

	return invitations, nil
}

// ListPendingByTenant returns pending invitations for a tenant.
func (s *InvitationService) ListPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	if tenantID == "" {
		return nil, ErrInvalidInvitation{Reason: "tenant ID is required"}
	}

	s.logger.Debug("listing pending invitations by tenant", "tenant_id", tenantID)

	invitations, err := s.invitationDAO.GetPendingByTenant(ctx, tenantID)
	if err != nil {
		s.logger.Error(err, "failed to list pending invitations by tenant")
		return nil, err
	}

	return invitations, nil
}

// CleanupExpired marks all expired invitations as expired.
// This should be called periodically to clean up stale invitations.
// Returns the number of invitations that were marked as expired.
func (s *InvitationService) CleanupExpired(ctx context.Context) (int, error) {
	s.logger.Debug("cleaning up expired invitations")

	// Use pagination to process all invitations
	pageQuery := datastore.NewPageQuery()
	pageQuery.PageSize = 100

	expiredCount := 0

	// One instant for the whole sweep, so every page is judged against the
	// same cutoff however long the iteration takes.
	now := s.clk.Now()

	err := s.invitationDAO.ForEachPage(ctx, pageQuery, func(result datastore.PageResult[*entities.Invitation]) error {
		for _, invitation := range result.Entities {
			// Only process pending invitations
			if invitation.Status != entities.InvitationStatusPending {
				continue
			}

			// Check if expired
			if invitation.IsExpired(now) {
				// Expire only the pending record that was read: one accepted
				// or reissued since keeps its record (#3359).
				read := stillPending(invitation)
				invitation.Expire(now)
				saveErr := invitationtx.SaveIf(ctx, s.invitationDAO, invitation, read)
				if errors.Is(saveErr, invitationtx.ErrConditionFailed) {
					s.logger.Debug("invitation changed before it could be expired",
						"invitation_id", invitation.ID,
						"reason", s.transitionRefused(ctx, invitation.ID, invitation.Token))
					continue
				}
				if saveErr != nil {
					s.logger.Error(saveErr, "failed to mark invitation as expired",
						"invitation_id", invitation.ID)
					continue
				}
				expiredCount++
			}
		}
		return nil
	})

	if err != nil {
		s.logger.Error(err, "failed during invitation cleanup")
		return expiredCount, err
	}

	if expiredCount > 0 {
		s.logger.Info("expired invitations cleaned up", "count", expiredCount)
	}

	return expiredCount, nil
}

// Delete removes an invitation by ID. Pending, revoked and expired
// invitations delete; an accepted invitation is refused with
// ErrInvalidInvitation, because it is the record that proves its user's
// redemption finished and deleting it would block that user's logins.
func (s *InvitationService) Delete(ctx context.Context, id uint64) error {
	if id == 0 {
		return ErrInvalidInvitation{Reason: "invitation ID is required"}
	}

	s.logger.Debug("deleting invitation", "invitation_id", id)

	invitation, err := s.invitationDAO.Get(ctx, id)
	if err != nil {
		s.logger.Debug("invitation not found for deletion", "invitation_id", id)
		return ErrInvitationNotFound{ID: id}
	}

	if invitation.Status == entities.InvitationStatusAccepted {
		return ErrInvalidInvitation{Reason: "an accepted invitation is the record of a finished redemption and cannot be deleted"}
	}

	// Delete only the unaccepted record that was read: a redemption in
	// between keeps its accepted record (#3359).
	err = invitationtx.DeleteIf(ctx, s.invitationDAO, invitation, unacceptedAs(invitation))
	if errors.Is(err, invitationtx.ErrConditionFailed) {
		return s.transitionRefused(ctx, invitation.ID, invitation.Token)
	}
	if err != nil {
		s.logger.Error(err, "failed to delete invitation")
		return ErrInvitationSaveFailed{Cause: err}
	}

	s.logger.Info("invitation deleted", "invitation_id", id)

	return nil
}

// emailExistsInTenant checks if an email is already registered in the tenant.
func (s *InvitationService) emailExistsInTenant(ctx context.Context, email, tenantID string, invitationID uint64) (bool, error) {
	pageQuery := datastore.NewPageQuery()
	pageQuery.PageSize = 100

	var matches []*entities.User

	err := s.userDAO.ForEachPage(ctx, pageQuery, func(result datastore.PageResult[*entities.User]) error {
		for _, user := range result.Entities {
			if user.Email == email && user.TenantID == tenantID {
				matches = append(matches, user)
			}
		}
		return nil
	})

	if err != nil && err != datastore.ErrStopIteration {
		return false, err
	}

	for _, user := range matches {
		if user.InvitationID == 0 || user.InvitationID != invitationID {
			return true, nil
		}
		// Registered against the record this invitation replaces: it
		// counts only once it completed that record's acceptance.
		current, err := s.invitationDAO.Get(ctx, invitationID)
		if err != nil {
			if errors.Is(err, datastore.ErrRecordNotFound) {
				continue
			}
			return false, err
		}
		if completedBy(current, user) {
			return true, nil
		}
	}
	return false, nil
}

// holdsToken reports whether the record a token lookup returned still holds
// that token. A tenant's owner invitation is one record (its id is the
// tenant's, see entities.NewInitialAdminInvitation), so a re-issue overwrites the record
// with a new token; an index entry left for the old token must not redeem it.
func holdsToken(inv *entities.Invitation, token string) bool {
	return inv != nil && inv.Token == token
}

// TenantHasOwner reports whether the tenant has an owner: a stored user of the
// tenant marked its owner whose ownership is finished. An owner made by
// registration, with no invitation, is; one who registered through an
// invitation is once that invitation is accepted, so a stale, unfinished
// owner registration does not block reissuing the owner invitation.
func (s *InvitationService) TenantHasOwner(ctx context.Context, tenantID string) (bool, error) {
	pageQuery := datastore.NewPageQuery()
	pageQuery.PageSize = 100

	var candidates []*entities.User
	err := s.userDAO.ForEachPage(ctx, pageQuery, func(result datastore.PageResult[*entities.User]) error {
		for _, user := range result.Entities {
			if user != nil && user.TenantID == tenantID && user.IsTenantOwner {
				candidates = append(candidates, user)
			}
		}
		return nil
	})
	if err != nil && err != datastore.ErrStopIteration {
		return false, err
	}
	for _, user := range candidates {
		owner, err := s.ownsByInvitation(ctx, user)
		if err != nil {
			return false, err
		}
		if owner {
			return true, nil
		}
	}
	return false, nil
}

// ownsByInvitation reports whether an owner-flagged user really owns the
// tenant: a user made owner some other way (no invitation) does, and a user
// who registered through an invitation does only once that invitation is
// accepted. A registration whose accept never landed, or whose invitation
// was since reissued, does not block a new owner invitation (#3359).
func (s *InvitationService) ownsByInvitation(ctx context.Context, user *entities.User) (bool, error) {
	if user.InvitationID == 0 {
		return true, nil
	}
	inv, err := s.invitationDAO.Get(ctx, user.InvitationID)
	if err != nil {
		if errors.Is(err, datastore.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return completedBy(inv, user), nil
}

// completedBy reports whether inv is the accepted redemption of user: the
// invitation the user registered with, accepted, and addressed to the
// user's email in the user's tenant. A tenant's owner invitation keeps its
// record ID when it is reissued, so the status alone would let a recipient
// superseded by a replacement reach the tenant once the replacement is
// accepted; the binding to the recipient refuses them (#3359).
func completedBy(inv *entities.Invitation, user *entities.User) bool {
	if inv == nil || user == nil ||
		inv.ID != user.InvitationID ||
		inv.Status != entities.InvitationStatusAccepted ||
		inv.TenantID != user.TenantID {
		return false
	}
	if inv.AcceptedByID == 0 {
		// Accepted before the record named its user (#3359): only the user
		// registered with exactly the invited email completes it. A case
		// variant is a different user, so a reissue cannot hand it over.
		return inv.Email == user.Email
	}
	return inv.AcceptedByID == user.ID && strings.EqualFold(inv.Email, user.Email)
}
