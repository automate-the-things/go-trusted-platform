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
	"os"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// undottedZone is a zone as a hand-written configuration may name it.
func undottedZone() entities.Zone {
	return entities.Zone{
		Name: "example.com",
		TTL:  3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{Name: "example.com.", MName: "ns1.example.com."},
		},
	}
}

// TestProcessZone_NameWithoutTrailingDotIsServed: a configured zone name
// without its trailing dot is stored where a query finds it.
func TestProcessZone_NameWithoutTrailingDotIsServed(t *testing.T) {
	origConfig := Configuration
	t.Cleanup(func() { Configuration = origConfig })
	Configuration = &Config{Logger: logging.DefaultLogger()}
	dao := mocks.NewMockZoneDAO()

	require.NoError(t, processZone(undottedZone(), dao, "public"))

	served := findZoneForQuery(context.Background(), "www.example.com.", dao)
	require.NotNil(t, served, "the configured zone is not found by a query")
	assert.Equal(t, "example.com.", served.Name)

	// A second start finds the stored zone instead of adding another.
	require.NoError(t, processZone(undottedZone(), dao, "public"))
	assert.Equal(t, 1, dao.ZoneCount())
}

// TestRun_ZoneNamesBecomeAbsolute: the service compares names with the
// configured zones, so Run gives them their trailing dot. The zone store here
// has no socket path, so the start ends before any listener opens.
func TestRun_ZoneNamesBecomeAbsolute(t *testing.T) {
	origConfig, origFactory, origArgs := Configuration, DatastoreFactory, os.Args
	t.Cleanup(func() {
		Configuration, DatastoreFactory, os.Args = origConfig, origFactory, origArgs
	})
	DatastoreFactory = nil
	config := &Config{
		InternalServer: &InternalServer{Zone: entities.Zone{Name: "example.internal"}},
		PublicServer:   &PublicServer{Zone: entities.Zone{Name: "example.com"}},
		QuicBaaS:       &quicbaas.Config{Transport: quicbaas.TransportUnix},
	}

	require.Error(t, Run("test", "test", logging.DefaultLogger(), config))

	assert.Equal(t, "example.internal.", config.InternalServer.Zone.Name)
	assert.Equal(t, "example.com.", config.PublicServer.Zone.Name)
}

// TestSave_NameWithoutTrailingDotIsServed is the same for the plugin's Save.
func TestSave_NameWithoutTrailingDotIsServed(t *testing.T) {
	origConfig, origDAO := Configuration, zoneDAO
	t.Cleanup(func() { Configuration, zoneDAO = origConfig, origDAO })
	Configuration = &Config{Logger: logging.DefaultLogger()}
	dao := mocks.NewMockZoneDAO()
	zoneDAO = dao

	stored := undottedZone()
	stored.ID = util.NewID([]byte("example.com."))
	require.NoError(t, dao.Save(context.Background(), &stored))

	zone := undottedZone()
	require.NoError(t, Save(context.Background(), &zone))

	require.NotNil(t, findZoneForQuery(context.Background(), "www.example.com.", dao))
}

// TestServerZone_NotConfigured: asking for the zone of a server that is not
// configured, or that names no zone, is an error and not a panic.
func TestServerZone_NotConfigured(t *testing.T) {
	configs := map[string]*Config{
		"no server": {},
		"no name":   {InternalServer: &InternalServer{}, PublicServer: &PublicServer{}},
	}
	for name, config := range configs {
		t.Run(name, func(t *testing.T) {
			svc, _ := createServiceWithMockDAO(t, "tenant-1")
			svc.params.Config = config

			_, err := svc.InternalZone(context.Background())
			require.ErrorIs(t, err, ErrServerZoneUndefined)
			_, err = svc.PublicZone(context.Background())
			require.ErrorIs(t, err, ErrServerZoneUndefined)
		})
	}
}
