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

package v1

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
)

// TestConfigDeliveryParams_RequireEK holds the webservice's config delivery
// handler to the platform config's `provisioning.require-ek` (#2608): unset
// leaves EK matching enforced, and `false` reaches the service.
func TestConfigDeliveryParams_RequireEK(t *testing.T) {
	logger := logging.NewLogger(slog.LevelDebug, nil)

	registry := &HandlerRegistry{params: RegistryParams{Logger: logger}}
	assert.Nil(t, registry.configDeliveryParams().RequireEKMatch, "no provisioning section: the service default (enforce)")

	registry = &HandlerRegistry{params: RegistryParams{Logger: logger, Provisioning: &configdelivery.Settings{}}}
	assert.Nil(t, registry.configDeliveryParams().RequireEKMatch, "require-ek unset: the service default (enforce)")

	relax := false
	registry = &HandlerRegistry{params: RegistryParams{Logger: logger, Provisioning: &configdelivery.Settings{RequireEK: &relax}}}
	got := registry.configDeliveryParams().RequireEKMatch
	require.NotNil(t, got)
	assert.False(t, *got, "require-ek: false relaxes EK matching")
}
