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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/miekg/dns"

	"github.com/stretchr/testify/assert"
)

func TestCoverage_DNSSECService_IsEnabled(t *testing.T) {
	svc := &DNSSECService{
		config: &DNSSECConfig{Enabled: true},
	}
	assert.True(t, svc.IsEnabled())

	svc.config.Enabled = false
	assert.False(t, svc.IsEnabled())
}

func TestCoverage_NewDNSSECServiceWithXKMS_NilConfig(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMS(nil, logging.DefaultLogger(), nil)
	assert.ErrorIs(t, err, ErrDNSSECConfigNil)
}

func TestCoverage_NewDNSSECServiceWithXKMS_NilLogger(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMS(&DNSSECConfig{}, nil, nil)
	assert.ErrorIs(t, err, ErrLoggerNil)
}

func TestCoverage_NewDNSSECServiceWithXKMS_NilAdapter(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMS(&DNSSECConfig{}, logging.DefaultLogger(), nil)
	assert.ErrorIs(t, err, ErrKeyStoreNil)
}

func TestCoverage_NewDNSSECServiceWithXKMSAndBackend_NilConfig(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMSAndBackend(nil, logging.DefaultLogger(), nil, "software")
	assert.ErrorIs(t, err, ErrDNSSECConfigNil)
}

func TestCoverage_NewDNSSECServiceWithXKMSAndBackend_NilLogger(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMSAndBackend(&DNSSECConfig{}, nil, nil, "software")
	assert.ErrorIs(t, err, ErrLoggerNil)
}

func TestCoverage_NewDNSSECServiceWithXKMSAndBackend_NilAdapter(t *testing.T) {
	_, err := NewDNSSECServiceWithXKMSAndBackend(&DNSSECConfig{}, logging.DefaultLogger(), nil, "software")
	assert.ErrorIs(t, err, ErrKeyStoreNil)
}

func TestCoverage_DNSSECService_GetAlgorithm(t *testing.T) {
	logger := createTestLogger()

	tests := []struct {
		name     string
		config   *DNSSECConfig
		expected uint8
	}{
		{
			name: "from KSK config",
			config: &DNSSECConfig{
				KSK: &DNSSECKeyConfig{Key: &common.KeyConfig{KeyAlgorithm: "ED25519"}},
			},
			expected: dns.ED25519,
		},
		{
			name: "from ZSK config when no KSK key",
			config: &DNSSECConfig{
				ZSK: &DNSSECKeyConfig{Key: &common.KeyConfig{KeyAlgorithm: "ED25519"}},
			},
			expected: dns.ED25519,
		},
		{
			name: "from default key",
			config: &DNSSECConfig{
				DefaultKey: &common.KeyConfig{KeyAlgorithm: "ED25519"},
			},
			expected: dns.ED25519,
		},
		{
			name:     "no config, default ECDSA",
			config:   &DNSSECConfig{},
			expected: dns.ECDSAP256SHA256,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &DNSSECService{config: tt.config, logger: logger}
			result := svc.getAlgorithm()
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCoverage_DNSSECService_GetAlgorithmForZone(t *testing.T) {
	logger := createTestLogger()

	tests := []struct {
		name     string
		config   *DNSSECConfig
		zone     *entities.Zone
		expected uint8
	}{
		{
			name:     "per-zone KSK override",
			config:   &DNSSECConfig{},
			zone:     &entities.Zone{KSK: &common.KeyConfig{KeyAlgorithm: "ED25519"}},
			expected: dns.ED25519,
		},
		{
			name:     "per-zone ZSK override",
			config:   &DNSSECConfig{},
			zone:     &entities.Zone{ZSK: &common.KeyConfig{KeyAlgorithm: "ED25519"}},
			expected: dns.ED25519,
		},
		{
			name:     "fallback to global",
			config:   &DNSSECConfig{DefaultKey: &common.KeyConfig{KeyAlgorithm: "RSA"}},
			zone:     &entities.Zone{},
			expected: dns.RSASHA256,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &DNSSECService{config: tt.config, logger: logger}
			result := svc.getAlgorithmForZone(tt.zone)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestCoverage_DNSSECService_GetEffectiveKeyConfig(t *testing.T) {
	logger := createTestLogger()
	defaultKey := &common.KeyConfig{KeyAlgorithm: "RSA"}
	overrideKey := &common.KeyConfig{KeyAlgorithm: "ED25519"}

	svc := &DNSSECService{
		config: &DNSSECConfig{DefaultKey: defaultKey},
		logger: logger,
	}

	result := svc.getEffectiveKeyConfig(&DNSSECKeyConfig{Key: overrideKey})
	assert.Equal(t, overrideKey, result)

	result = svc.getEffectiveKeyConfig(&DNSSECKeyConfig{})
	assert.Equal(t, defaultKey, result)

	result = svc.getEffectiveKeyConfig(nil)
	assert.Equal(t, defaultKey, result)

	svc2 := &DNSSECService{config: &DNSSECConfig{}, logger: logger}
	result = svc2.getEffectiveKeyConfig(nil)
	assert.Nil(t, result)
}
