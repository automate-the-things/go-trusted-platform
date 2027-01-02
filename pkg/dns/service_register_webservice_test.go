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
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_ExtractHostnameFromCN(t *testing.T) {
	tests := []struct {
		name     string
		cn       string
		zoneName string
		expected string
	}{
		{"simple hostname", "server.example.internal.", "example.internal.", "server"},
		{"deep subdomain", "a.b.example.internal.", "example.internal.", "a.b"},
		{"bare zone", "example.internal.", "example.internal.", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractHostnameFromCN(tt.cn, tt.zoneName)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestZoneForName_LongestStoredSuffix(t *testing.T) {
	mockDAO := mocks.NewMockZoneDAO()
	for _, name := range []string{"example.com.", "internal.example.com."} {
		mockDAO.AddZone(&entities.Zone{ID: util.NewID([]byte(name)), Name: name, TenantID: "platform"})
	}
	svc := &Service{
		params:  &Params{TenantID: "platform", Config: &Config{Logger: logging.DefaultLogger()}},
		zoneDAO: mockDAO,
	}

	tests := []struct {
		name string
		want string
	}{
		{"www.internal.example.com.", "internal.example.com."},
		{"a.b.internal.example.com", "internal.example.com."},
		{"internal.example.com.", "internal.example.com."},
		{"www.example.com.", "example.com."},
		{"example.com", "example.com."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zone, err := svc.zoneForName(context.Background(), tt.name)
			require.NoError(t, err)
			assert.Equal(t, tt.want, zone.Name)
		})
	}
}

func TestZoneForName_Failures(t *testing.T) {
	newService := func(dao *mocks.MockZoneDAO) *Service {
		return &Service{
			params:  &Params{TenantID: "platform", Config: &Config{Logger: logging.DefaultLogger()}},
			zoneDAO: dao,
		}
	}

	t.Run("no zone holds the name", func(t *testing.T) {
		_, err := newService(mocks.NewMockZoneDAO()).zoneForName(context.Background(), "www.example.com.")
		assert.ErrorIs(t, err, ErrZoneNotFound)
	})

	t.Run("a lookup error is returned, not skipped", func(t *testing.T) {
		mockDAO := mocks.NewMockZoneDAO()
		mockDAO.AddZone(&entities.Zone{ID: util.NewID([]byte("example.com.")), Name: "example.com.", TenantID: "platform"})
		mockDAO.GetFunc = func(context.Context, uint64) (*entities.Zone, error) { return nil, mocks.ErrMockGet }
		_, err := newService(mockDAO).zoneForName(context.Background(), "www.example.com.")
		assert.ErrorIs(t, err, mocks.ErrMockGet)
	})

	t.Run("another tenant's subzone is refused, not bypassed", func(t *testing.T) {
		mockDAO := mocks.NewMockZoneDAO()
		mockDAO.AddZone(&entities.Zone{ID: util.NewID([]byte("example.com.")), Name: "example.com.", TenantID: "platform"})
		mockDAO.AddZone(&entities.Zone{ID: util.NewID([]byte("internal.example.com.")), Name: "internal.example.com.", TenantID: "other"})
		_, err := newService(mockDAO).zoneForName(context.Background(), "www.internal.example.com.")
		assert.ErrorIs(t, err, ErrUnauthorizedZoneAccess)
	})
}

func TestCoverage_Service_RegisterWebservice_EmptyCN(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	err := svc.RegisterWebservice(ctx, "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "certificate CN is required")
}

func TestCoverage_Service_RegisterWebservice_NoMatchingZone(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = &InternalServer{
		Zone: entities.Zone{Name: "internal.local."},
	}
	svc.params.Config.PublicServer = &PublicServer{
		Zone: entities.Zone{Name: "example.com."},
	}
	ctx := context.Background()

	err := svc.RegisterWebservice(ctx, "server.unknown.net")
	assert.ErrorIs(t, err, ErrCNOutsideZones)
}

func TestCoverage_Service_RegisterWebservice_InternalZone_NoIP(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = &InternalServer{
		Zone: entities.Zone{Name: "internal.local."},
	}
	svc.params.Config.PublicServer = nil

	zoneName := "internal.local."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "server.internal.local")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no IP address available")
}

func TestCoverage_Service_RegisterWebservice_InternalZone_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = &InternalServer{
		Zone: entities.Zone{Name: "internal.local."},
	}
	svc.params.Config.PublicServer = nil
	svc.params.PrivateIPv4 = net.ParseIP("192.0.2.10")

	zoneName := "internal.local."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "server.internal.local")
	require.NoError(t, err)
}

func TestCoverage_Service_RegisterWebservice_DuplicateSkipped(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = &InternalServer{
		Zone: entities.Zone{Name: "internal.local."},
	}
	svc.params.Config.PublicServer = nil
	svc.params.PrivateIPv4 = net.ParseIP("192.0.2.10")

	zoneName := "internal.local."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords: []*entities.ARecord{
				{Name: "server", Value: "192.0.2.10", TTL: 3600},
			},
		},
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "server.internal.local")
	require.NoError(t, err)
}

func TestCoverage_Service_RegisterWebservice_PublicZone(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = nil
	svc.params.Config.PublicServer = &PublicServer{
		Zone: entities.Zone{Name: "example.com."},
	}
	svc.params.PublicIPv4 = net.ParseIP("203.0.113.1")

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "api.example.com")
	require.NoError(t, err)
}

func TestCoverage_Service_RegisterWebservice_ConfigIP(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = &InternalServer{
		Zone: entities.Zone{Name: "internal.local."},
	}
	svc.params.Config.PrivateIPv4 = "198.51.100.1"
	svc.params.Config.PublicServer = nil

	zoneName := "internal.local."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "myhost.internal.local")
	require.NoError(t, err)
}

func TestCoverage_Service_RegisterWebservice_PublicConfigIP(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	svc.params.Config.InternalServer = nil
	svc.params.Config.PublicServer = &PublicServer{
		Zone: entities.Zone{Name: "example.com."},
	}
	svc.params.Config.PublicIPv4 = "198.51.100.1"

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	ctx := context.Background()
	err := svc.RegisterWebservice(ctx, "web.example.com")
	require.NoError(t, err)
}

// TestRegisterWebservice_ConfiguredAddressWins pins the record a webservice
// registers to the configured dns.private-ipv4 / dns.public-ipv4 when the host
// also detected an address. A boot node detects its default-route address,
// not the VLAN it serves; registering that beside the zone's static record
// hands clients an address they cannot reach.
func TestRegisterWebservice_ConfiguredAddressWins(t *testing.T) {
	cases := []struct {
		name      string
		zoneName  string
		cn        string
		configure func(*Service)
		want      string
		notWant   string
	}{
		{
			name:     "internal",
			zoneName: "example.internal.",
			cn:       "cp.example.internal",
			configure: func(s *Service) {
				s.params.Config.InternalServer = &InternalServer{Zone: entities.Zone{Name: "example.internal."}}
				s.params.Config.PrivateIPv4 = "192.0.2.1"
				s.params.PrivateIPv4 = net.ParseIP("192.0.2.60")
			},
			want:    "192.0.2.1",
			notWant: "192.0.2.60",
		},
		{
			name:     "public",
			zoneName: "example.com.",
			cn:       "cp.example.com",
			configure: func(s *Service) {
				s.params.Config.PublicServer = &PublicServer{Zone: entities.Zone{Name: "example.com."}}
				s.params.Config.PublicIPv4 = "198.51.100.1"
				s.params.PublicIPv4 = net.ParseIP("203.0.113.1")
			},
			want:    "198.51.100.1",
			notWant: "203.0.113.1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
			tc.configure(svc)
			mockDAO.AddZone(&entities.Zone{
				ID:       util.NewID([]byte(tc.zoneName)),
				Name:     tc.zoneName,
				TenantID: "tenant-1",
				TTL:      3600,
			})

			ctx := context.Background()
			require.NoError(t, svc.RegisterWebservice(ctx, tc.cn))

			zone, err := mockDAO.GetByName(ctx, tc.zoneName)
			require.NoError(t, err)
			var values []string
			for _, rec := range zone.RecordSet.ARecords {
				if rec.Name == "cp" {
					values = append(values, rec.Value)
				}
			}
			assert.Equal(t, []string{tc.want}, values,
				"the record must carry the configured address, never the detected %s", tc.notWant)
		})
	}
}

func TestConfiguredOrDetected(t *testing.T) {
	assert.Equal(t, "192.0.2.1", configuredOrDetected("192.0.2.1", net.ParseIP("192.0.2.60")))
	assert.Equal(t, "192.0.2.60", configuredOrDetected("", net.ParseIP("192.0.2.60")))
	assert.Equal(t, "", configuredOrDetected("", nil))
}
