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

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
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

// TestConfigDeliveryParams_IDevIDChecker: the checker is wired when the device
// service, the profile service and the CA are there, and is a plain nil when
// one is missing, so that the service refuses diskless configurations.
func TestConfigDeliveryParams_IDevIDChecker(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, nil)
	ca := struct {
		trustedca.CACertificateAuthority
	}{}
	services := func(devices *devicepkg.Service, profiles *devicepkg.ProfileService) *service.Registry {
		reg, err := service.NewRegistry(logger, devices, profiles, nil, nil, stubDAOFactory{})
		require.NoError(t, err)
		return reg
	}
	devices, profiles := &devicepkg.Service{}, &devicepkg.ProfileService{}

	for name, params := range map[string]RegistryParams{
		"no service registry": {CA: ca},
		"no device service":   {CA: ca, ServiceRegistry: services(nil, profiles)},
		"no profile service":  {CA: ca, ServiceRegistry: services(devices, nil)},
		"no CA":               {ServiceRegistry: services(devices, profiles)},
	} {
		params.Logger = logger
		registry := &HandlerRegistry{params: params}
		assert.True(t, registry.configDeliveryParams().IDevIDChecker == nil, name)
	}

	registry := &HandlerRegistry{params: RegistryParams{Logger: logger, CA: ca, ServiceRegistry: services(devices, profiles)}}
	assert.NotNil(t, registry.configDeliveryParams().IDevIDChecker, "every dependency is there")
}
