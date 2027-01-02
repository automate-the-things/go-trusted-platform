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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/mocks"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_ProcessZone_EmptyName(t *testing.T) {
	mockDAO := mocks.NewMockZoneDAO()
	zone := entities.Zone{Name: ""}

	err := processZone(zone, mockDAO, "internal")
	assert.ErrorIs(t, err, ErrServerZoneUndefined)
	assert.Contains(t, err.Error(), "internal server")
}

func TestCoverage_ProcessZone_NewZone(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	Configuration = &Config{
		Logger: logging.DefaultLogger(),
	}

	mockDAO := mocks.NewMockZoneDAO()
	zone := entities.Zone{
		Name: "newzone.com.",
		TTL:  3600,
		RecordSet: entities.RecordSet{
			SOARecord: entities.SOARecord{
				Name:  "newzone.com.",
				MName: "ns1.newzone.com.",
			},
		},
	}

	err := processZone(zone, mockDAO, "public")
	require.NoError(t, err)
	assert.Equal(t, 1, mockDAO.ZoneCount())
}

// A configured zone is not written over a stored one that cannot be decoded.
func TestProcessZone_KeepsUnreadableStoredZone(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()
	Configuration = &Config{Logger: logging.DefaultLogger()}

	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	defer func() { assert.NoError(t, storage.Stop(ctx)) }()

	const name = "example.com."
	id := util.NewID([]byte(name))
	stored := []byte(`{"name":"example.com.","ttl":`)
	require.NoError(t, storage.Put(ctx, "Zone", id, stored, 0))
	storage.QueryError = errors.New("no index")

	err := processZone(entities.Zone{Name: name, TTL: 3600},
		quicbaas.NewZoneDAO(storage, logging.DefaultLogger()), "public")

	var zoneErr *ZoneError
	require.ErrorAs(t, err, &zoneErr)
	assert.Equal(t, "look up", zoneErr.Op)
	var unreadable quicbaas.ErrDeserializationFailed
	assert.ErrorAs(t, err, &unreadable)

	kept, found, err := storage.Get(ctx, "Zone", id, 0)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, stored, kept)
}

func TestProcessZone_FailureNamesTheZone(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()
	Configuration = &Config{Logger: logging.DefaultLogger()}

	// A failed read, although its text says "not found".
	errShardNotFound := errors.New("shard not found")

	cases := map[string]struct {
		breakDAO func(*mocks.MockZoneDAO)
		op       string
		cause    error
	}{
		"lookup": {
			breakDAO: func(m *mocks.MockZoneDAO) {
				m.GetByNameFunc = func(context.Context, string) (*entities.Zone, error) { return nil, mocks.ErrMockGet }
			},
			op:    "look up",
			cause: mocks.ErrMockGet,
		},
		"lookup whose text says not found": {
			breakDAO: func(m *mocks.MockZoneDAO) {
				m.GetByNameFunc = func(context.Context, string) (*entities.Zone, error) { return nil, errShardNotFound }
			},
			op:    "look up",
			cause: errShardNotFound,
		},
		"save": {
			breakDAO: func(m *mocks.MockZoneDAO) {
				m.SaveFunc = func(context.Context, *entities.Zone) error { return mocks.ErrMockSave }
			},
			op:    "save",
			cause: mocks.ErrMockSave,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			mockDAO := mocks.NewMockZoneDAO()
			tc.breakDAO(mockDAO)

			err := processZone(entities.Zone{Name: "newzone.com."}, mockDAO, "public")

			var zoneErr *ZoneError
			require.ErrorAs(t, err, &zoneErr)
			assert.Equal(t, tc.op, zoneErr.Op)
			assert.Equal(t, "newzone.com.", zoneErr.Zone)
			assert.ErrorIs(t, err, tc.cause)
			assert.Equal(t, "failed to "+tc.op+" zone newzone.com.: "+tc.cause.Error(), err.Error())
		})
	}
}

func TestCoverage_ProcessZone_ExistingZone(t *testing.T) {
	origConfig := Configuration
	defer func() { Configuration = origConfig }()

	// DNSSEC disabled
	Configuration = &Config{
		Logger: logging.DefaultLogger(),
	}

	mockDAO := mocks.NewMockZoneDAO()
	existing := &entities.Zone{
		ID:   util.NewID([]byte("existing.com.")),
		Name: "existing.com.",
		TTL:  3600,
	}
	mockDAO.AddZone(existing)

	zone := entities.Zone{
		Name: "existing.com.",
		TTL:  3600,
	}

	err := processZone(zone, mockDAO, "internal")
	require.NoError(t, err)
}
