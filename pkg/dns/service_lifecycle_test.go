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

package dns

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_Service_DNSSECService_ReturnsNil(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	assert.Nil(t, svc.DNSSECService())
}

func TestCoverage_Service_IsDNSSECEnabled_False(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	assert.False(t, svc.IsDNSSECEnabled())
}

func TestCoverage_IsRunning_WhenNotStarted(t *testing.T) {
	assert.False(t, IsRunning())
}

func TestCoverage_Stop_WhenNotRunning(t *testing.T) {
	err := Stop()
	assert.ErrorIs(t, err, ErrDNSNotRunning)
}

func TestCoverage_NewService_DNSSECEnabled_NoKeyStore(t *testing.T) {
	logger := logging.DefaultLogger()
	mockStorage := quicbaas.NewMockStorage()
	err := mockStorage.Start(context.Background())
	require.NoError(t, err)
	ds := NewDatastore(mockStorage, logger)

	svcParams := &Params{
		TenantID: "tenant-1",
		Config: &Config{
			Logger: logger,
			DNSSEC: &DNSSECConfig{
				Enabled: true,
				DefaultKey: &common.KeyConfig{
					KeyAlgorithm: "ECDSA",
					ECCConfig:    &common.ECCConfig{Curve: "P-256"},
				},
			},
		},
		Datastore: ds,
	}

	_, err = NewService(svcParams)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "DNSSEC is enabled but no key store")
}

func TestCoverage_NewService_DNSSECEnabled_WithKeyStore(t *testing.T) {
	logger := logging.DefaultLogger()
	mockStorage := quicbaas.NewMockStorage()
	err := mockStorage.Start(context.Background())
	require.NoError(t, err)
	ds := NewDatastore(mockStorage, logger)

	store := NewMockKeyStore()
	svcParams := &Params{
		TenantID: "tenant-1",
		Config: &Config{
			Logger: logger,
			DNSSEC: &DNSSECConfig{
				Enabled: true,
				DefaultKey: &common.KeyConfig{
					KeyAlgorithm: "ECDSA",
					ECCConfig:    &common.ECCConfig{Curve: "P-256"},
				},
				SignatureExpiry: "30d",
				NSECMode:        "nsec",
			},
		},
		Datastore:      ds,
		DNSSECKeyStore: store,
	}

	svc, err := NewService(svcParams)
	require.NoError(t, err)
	assert.True(t, svc.IsDNSSECEnabled())
	assert.NotNil(t, svc.DNSSECService())
}
