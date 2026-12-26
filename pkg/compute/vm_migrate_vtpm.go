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

package compute

import (
	"context"
	"errors"
)

// MigrationDestinationAppraiser decides whether a vTPM guest may move to a
// destination host. The class of a host and the order of the classes belong to
// go-xkms; this package only acts on the verdict.
type MigrationDestinationAppraiser interface {
	// AppraiseDestination returns nil only when destination (the host:port of
	// the peer daemon's mTLS gRPC endpoint) was appraised at a class equal to
	// or higher than this host's. It returns ErrMigrationDestinationClassLower
	// for a lower class and ErrMigrationDestinationNotAppraised for a host
	// without an appraisal; any other error counts as not appraised.
	AppraiseDestination(ctx context.Context, destination string, spec *MigrationSpec) error
}

var (
	// ErrMigrationDestinationNotAppraised is returned when a vTPM guest's
	// destination has no appraisal: no MigrationDestinationAppraiser is wired,
	// or it reached no verdict.
	ErrMigrationDestinationNotAppraised = errors.New("migration destination of a guest with a vTPM is not appraised")

	// ErrMigrationDestinationClassLower is returned when a vTPM guest's
	// destination was appraised at a lower class than the source.
	ErrMigrationDestinationClassLower = errors.New("migration destination is appraised at a lower class than the source")
)

// appraiseVTPMDestination refuses a destination that was not appraised at an
// equal or higher class. It fails closed: without an appraiser, or without a
// verdict from it, the destination is not appraised.
func (o *QEMUOrchestrator) appraiseVTPMDestination(ctx context.Context, destination string, spec *MigrationSpec) error {
	appraiser := o.config.MigrationAppraiser
	if appraiser == nil {
		return &SentinelCauseError{Sentinel: ErrMigrationDestinationNotAppraised, Cause: &MessageError{Msg: "no destination appraiser is configured"}}
	}
	err := appraiser.AppraiseDestination(ctx, destination, spec)
	if err == nil || errors.Is(err, ErrMigrationDestinationClassLower) || errors.Is(err, ErrMigrationDestinationNotAppraised) {
		return err
	}
	return &SentinelCauseError{Sentinel: ErrMigrationDestinationNotAppraised, Cause: err}
}
