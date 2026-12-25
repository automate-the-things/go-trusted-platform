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

package tenant

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	qberrors "github.com/jeremyhahn/go-quicbaas/pkg/errors"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// VRFInfo is the routing domain a tenant holds.
type VRFInfo struct {
	// Name is the VRF's name.
	Name string

	// L3VNI is the VRF's layer 3 VXLAN network identifier.
	L3VNI uint32
}

// NetworkIdentity assigns each tenant its VRF and keeps the assignment. The
// SDN layer owns the records; the tenant manager only asks for them.
type NetworkIdentity interface {
	// Attach returns the tenant's VRF, assigning one when it has none.
	Attach(ctx context.Context, tenantID string) (VRFInfo, error)

	// Detach removes the tenant's VRF. A tenant without one answers
	// ErrVRFNotAttached.
	Detach(ctx context.Context, tenantID string) error

	// Get returns the tenant's VRF. A tenant without one answers
	// ErrVRFNotAttached.
	Get(ctx context.Context, tenantID string) (VRFInfo, error)
}

// ErrVRFNotAttached is returned by a NetworkIdentity for a tenant that has
// no VRF.
type ErrVRFNotAttached struct {
	// TenantID is the tenant without a VRF.
	TenantID string
}

// Error implements error.
func (e ErrVRFNotAttached) Error() string {
	return fmt.Sprintf("tenant %q has no VRF", e.TenantID)
}

// ErrVRFOperationFailed is returned when the network identity fails to
// attach, detach or read a tenant's VRF.
type ErrVRFOperationFailed struct {
	TenantID  string
	Operation string
	Err       error
}

// Error implements error.
func (e ErrVRFOperationFailed) Error() string {
	return fmt.Sprintf("tenant %q: VRF %s failed: %v", e.TenantID, e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e ErrVRFOperationFailed) Unwrap() error {
	return e.Err
}

// withVRF sets the VRF of entity, a copy the caller owns, from the network
// identity and returns it. A tenant without a VRF, or a manager without a
// network identity, gives a nil VRF; any other read failure is returned. A
// tenant the network identity has no VRF for, such as one made before tenants
// got VRFs, is logged once until a VRF is seen on it.
func (m *Manager) withVRF(ctx context.Context, entity *TenantEntity) (*TenantEntity, error) {
	entity.VRF = nil
	if m.network == nil {
		return entity, nil
	}
	info, err := m.network.Get(ctx, entity.ID)
	if err != nil {
		var none ErrVRFNotAttached
		if errors.As(err, &none) {
			if _, warned := m.vrfWarned.LoadOrStore(entity.ID, struct{}{}); !warned {
				m.logger.Warn("tenant has no VRF, so its network is not isolated",
					slog.String("tenant_id", entity.ID),
					slog.String("name", entity.Name),
				)
			}
			return entity, nil
		}
		return nil, ErrVRFOperationFailed{TenantID: entity.ID, Operation: "get", Err: err}
	}
	m.vrfWarned.Delete(entity.ID)
	entity.VRF = &info
	return entity, nil
}

// detachVRF removes the tenant's VRF. A tenant without one is already
// detached, so a delete that is run again passes.
func (m *Manager) detachVRF(ctx context.Context, tenantID string) error {
	if m.network == nil {
		return nil
	}
	err := m.network.Detach(ctx, tenantID)
	var none ErrVRFNotAttached
	if err == nil || errors.As(err, &none) {
		return nil
	}
	return ErrVRFOperationFailed{TenantID: tenantID, Operation: "detach", Err: err}
}

// reattachVRF gives the tenant a VRF again after deleteErr stopped its
// delete. It does not end with the request: a delete cancelled after the
// detach would leave the tenant without one. A tenant that deleteErr or IAM
// says is gone gets none, because nothing would free that number again. When
// IAM cannot say, the tenant is taken to exist.
func (m *Manager) reattachVRF(ctx context.Context, tenantID string, deleteErr error) error {
	if m.network == nil || sdkerrors.IsNotFound(deleteErr) || qberrors.IsNotFound(deleteErr) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	if _, err := m.getFromIAM(ctx, tenantID); err != nil && isTenantAbsent(err) {
		return nil
	}
	info, err := m.network.Attach(ctx, tenantID)
	if err != nil {
		m.logger.Error("failed to attach a VRF again after a failed delete",
			slog.String("tenant_id", tenantID),
			slog.Any("error", err),
		)
		return ErrVRFOperationFailed{TenantID: tenantID, Operation: "attach", Err: err}
	}
	m.logger.Info("VRF attached again after a failed delete",
		slog.String("tenant_id", tenantID),
		slog.String("vrf", info.Name),
		slog.Uint64("l3vni", uint64(info.L3VNI)),
	)
	return nil
}
