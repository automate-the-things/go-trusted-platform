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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// embeddedPortDecider is the port decider of the tests that build a
// policy.Engine: the embedded sdn_port policy (#2612). A build without the
// opa tag has no engine to decide with, so those tests skip.
func embeddedPortDecider(t *testing.T) policy.PortDecider {
	t.Helper()
	d, err := policy.NewEmbeddedPortDecider(context.Background())
	if errors.As(err, new(opa.ErrOPANotBuilt)) {
		t.Skip("the SDN port decision needs the opa build tag")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}
