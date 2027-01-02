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

package daemon

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	parallelZone  = "parallel.internal."
	parallelCalls = 16
)

// meetingDNSService is a DNS service whose Zone answers once every parallel
// call has read the zone, so calls that read a zone, change it and save it
// with a Save of their own all start from the same records.
type meetingDNSService struct {
	*dns.Service
	readers sync.WaitGroup
}

func (m *meetingDNSService) Zone(ctx context.Context, name string) (*entities.Zone, error) {
	zone, err := m.Service.Zone(ctx, name)
	m.readers.Done()
	m.readers.Wait()
	return zone, err
}

// SignZone accepts the zone: the service has no DNSSEC key store.
func (m *meetingDNSService) SignZone(*entities.Zone) error { return nil }

// runParallel makes parallelCalls calls at the same time on a zone that holds
// seed, and returns the zone they leave.
func runParallel(
	t *testing.T, seed []*entities.ARecord, call func(*DNSServiceServer, int) error,
) *entities.Zone {
	t.Helper()
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	service := newTenantDNSService(t, storage, "tenant-a")
	require.NoError(t, service.CreateZoneFrom(ctx, &entities.Zone{
		Name: parallelZone, TTL: 3600, RecordSet: entities.RecordSet{ARecords: seed},
	}))

	meeting := &meetingDNSService{Service: service}
	meeting.readers.Add(parallelCalls)
	server := NewDNSServiceServer(meeting, testLogger())
	errs := make(chan error, parallelCalls)
	for i := range parallelCalls {
		go func() { errs <- call(server, i) }()
	}
	for range parallelCalls {
		require.NoError(t, <-errs)
	}
	zone, err := service.Zone(ctx, parallelZone)
	require.NoError(t, err)
	return zone
}

func parallelName(i int) string { return fmt.Sprintf("host%d", i) }

func parallelRecord(i int, address string) *platformv1.Record {
	return &platformv1.Record{
		Type:   platformv1.RecordType_RECORD_TYPE_A,
		Record: &platformv1.Record_A{A: &platformv1.ARecord{Name: parallelName(i), Value: address, Ttl: 300}},
	}
}

// parallelSeed holds one record for each call.
func parallelSeed() []*entities.ARecord {
	records := make([]*entities.ARecord, 0, parallelCalls)
	for i := range parallelCalls {
		records = append(records, &entities.ARecord{Name: parallelName(i), Value: "192.0.2.1", TTL: 300})
	}
	return records
}

func TestDNSServiceServer_ParallelAddRecordKeepsEveryRecord(t *testing.T) {
	zone := runParallel(t, nil, func(server *DNSServiceServer, i int) error {
		_, err := server.AddRecord(context.Background(), &platformv1.AddRecordRequest{
			ZoneName: parallelZone, Record: parallelRecord(i, "192.0.2.1"),
		})
		return err
	})
	names := map[string]bool{}
	for _, record := range zone.RecordSet.ARecords {
		names[record.Name] = true
	}
	assert.Len(t, names, parallelCalls)
	assert.Len(t, zone.RecordSet.ARecords, parallelCalls)
}

func TestDNSServiceServer_ParallelUpdateRecordKeepsEveryChange(t *testing.T) {
	zone := runParallel(t, parallelSeed(), func(server *DNSServiceServer, i int) error {
		_, err := server.UpdateRecord(context.Background(), &platformv1.UpdateRecordRequest{
			ZoneName:  parallelZone,
			OldRecord: parallelRecord(i, "192.0.2.1"),
			NewRecord: parallelRecord(i, "192.0.2.2"),
		})
		return err
	})
	require.Len(t, zone.RecordSet.ARecords, parallelCalls)
	for _, record := range zone.RecordSet.ARecords {
		assert.Equal(t, "192.0.2.2", record.Value, record.Name)
	}
}

func TestDNSServiceServer_ParallelDeleteRecordRemovesEveryRecord(t *testing.T) {
	zone := runParallel(t, parallelSeed(), func(server *DNSServiceServer, i int) error {
		_, err := server.DeleteRecord(context.Background(), &platformv1.DeleteRecordRequest{
			ZoneName: parallelZone, Type: platformv1.RecordType_RECORD_TYPE_A, Name: parallelName(i),
		})
		return err
	})
	assert.Empty(t, zone.RecordSet.ARecords)
}

// TestDNSServiceServer_ParallelSignZoneKeepsAddedRecords: half of the calls
// sign the zone and the other half add a record to it.
func TestDNSServiceServer_ParallelSignZoneKeepsAddedRecords(t *testing.T) {
	zone := runParallel(t, nil, func(server *DNSServiceServer, i int) error {
		if i%2 == 0 {
			_, err := server.SignZone(context.Background(), &platformv1.SignZoneRequest{ZoneName: parallelZone})
			return err
		}
		_, err := server.AddRecord(context.Background(), &platformv1.AddRecordRequest{
			ZoneName: parallelZone, Record: parallelRecord(i, "192.0.2.1"),
		})
		return err
	})
	assert.Len(t, zone.RecordSet.ARecords, parallelCalls/2)
}

// TestDNSServiceServer_ParallelUpdateZoneKeepsBothSettings: half of the calls
// set the TTL and the other half the description.
func TestDNSServiceServer_ParallelUpdateZoneKeepsBothSettings(t *testing.T) {
	zone := runParallel(t, parallelSeed(), func(server *DNSServiceServer, i int) error {
		req := &platformv1.UpdateZoneRequest{Name: parallelZone, Ttl: 1800}
		if i%2 == 0 {
			req = &platformv1.UpdateZoneRequest{Name: parallelZone, Description: "updated"}
		}
		_, err := server.UpdateZone(context.Background(), req)
		return err
	})
	assert.Equal(t, uint32(1800), zone.TTL)
	assert.Equal(t, "updated", zone.Description)
}
