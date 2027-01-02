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

package policy

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// allowAllDecider admits every port: a decider silent on the admission zone.
type allowAllDecider struct{}

func (allowAllDecider) DecidePort(context.Context, PortEvidence) (*PortDecision, error) {
	return &PortDecision{Allowed: true}, nil
}

// TestValidateAdmissionZone_EmptyRefused refuses an empty zone before the
// decider is asked, even when the decider would admit it.
func TestValidateAdmissionZone_EmptyRefused(t *testing.T) {
	err := ValidateAdmissionZone(context.Background(), allowAllDecider{}, zone.Defaults(), "")
	var target ErrAdmissionZone
	require.True(t, errors.As(err, &target), "got %v", err)
	assert.Equal(t, zone.Zone(""), target.Zone)
	assert.Equal(t, admissionUndeclared, target.Reason)
}
