// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// invitationAbsent reports whether err says that the store holds no such
// invitation. Any other error says nothing about whether it exists.
func invitationAbsent(err error) bool {
	return errors.Is(err, datastore.ErrRecordNotFound) ||
		errors.As(err, new(quicbaas.ErrNotFound)) ||
		errors.As(err, new(quicbaas.ErrNotFoundByIndex)) ||
		quicbaas.IsNotFound(err)
}

// lookupFailed logs and wraps a store failure met while looking an invitation
// up. The token is a credential, so neither the log nor the error carries it.
func (s *InvitationService) lookupFailed(operation string, err error) error {
	s.logger.Error(err, "invitation lookup failed", "operation", operation)
	return fmt.Errorf("%s: %w", operation, err)
}
