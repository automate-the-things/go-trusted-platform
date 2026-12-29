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

//go:build !opa

package policy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestNewEmbeddedPortDecider_NoOPABuild_Refused: a build without the opa tag
// has no embedded port decider to hand out.
func TestNewEmbeddedPortDecider_NoOPABuild_Refused(t *testing.T) {
	d, err := NewEmbeddedPortDecider(context.Background())
	require.ErrorIs(t, err, opa.ErrOPANotBuilt{})
	assert.Nil(t, d)
}

// TestPortDecision_NoOPABuild_FailsClosed: without an engine no zone admits a
// device, and a certificate that the policy would admit leaves its port
// unauthorized and without a policy.
func TestPortDecision_NoOPABuild_FailsClosed(t *testing.T) {
	err := ValidateAdmissionZone(context.Background(), testPortDecider(), zone.Defaults(), zone.ZoneStorage)
	assert.ErrorIs(t, err, opa.ErrOPANotBuilt{})

	engine := createTestEngineWithZones(t)
	err = engine.AuthenticatePort("port1", createZoneCert(t, "tenant-1", "control-plane"))
	require.ErrorIs(t, err, opa.ErrOPANotBuilt{})

	state, err := engine.GetPortState("port1")
	require.NoError(t, err)
	assert.Equal(t, PortStateUnauthorized, state)
	_, err = engine.GetPolicy("port1")
	assert.Error(t, err)
}
