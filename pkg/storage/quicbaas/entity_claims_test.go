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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestEntityClaims_WithoutARunningServer(t *testing.T) {
	assert.Nil(t, NewEntityClaims(nil), "a remote store has no claims")

	server, err := NewEmbeddedServer(TestConfig(t), logging.DefaultLogger())
	require.NoError(t, err)
	claims := NewEntityClaims(server)
	var wiring *EmbeddedQRDBWiringError
	_, err = claims.Create(context.Background(), "claim_test", 1, nil)
	require.ErrorAs(t, err, &wiring)
	_, err = claims.CompareAndDelete(context.Background(), "claim_test", 1, nil)
	require.ErrorAs(t, err, &wiring)
}
