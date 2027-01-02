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

package compute

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// refusingPortDecider answers every question with the error of the missing
// engine.
type refusingPortDecider struct{ err error }

func (d refusingPortDecider) DecidePort(context.Context, policy.PortEvidence) (*policy.PortDecision, error) {
	return nil, d.err
}

// embeddedPortDecider is the port decider of a build without the opa tag. There
// is no engine, so it refuses every question: a test that needs an answer
// carries the tag, and the rest run in both builds.
func embeddedPortDecider(t *testing.T) policy.PortDecider {
	t.Helper()
	_, err := policy.NewEmbeddedPortDecider(context.Background())
	require.ErrorIs(t, err, opa.ErrOPANotBuilt{})
	return refusingPortDecider{err: err}
}
