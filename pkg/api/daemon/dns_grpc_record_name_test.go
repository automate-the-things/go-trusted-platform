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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const recordNameZone = "names.internal."

// sameValueRecord is a record of recordType with one fixed value, owned by name.
func sameValueRecord(recordType platformv1.RecordType, name string) *platformv1.Record {
	record := &platformv1.Record{Type: recordType}
	switch recordType {
	case platformv1.RecordType_RECORD_TYPE_A:
		record.Record = &platformv1.Record_A{A: &platformv1.ARecord{Name: name, Value: "192.0.2.5", Ttl: 300}}
	case platformv1.RecordType_RECORD_TYPE_AAAA:
		record.Record = &platformv1.Record_Aaaa{Aaaa: &platformv1.AAAARecord{Name: name, Value: "2001:db8::5", Ttl: 300}}
	case platformv1.RecordType_RECORD_TYPE_TLSA:
		record.Record = &platformv1.Record_Tlsa{Tlsa: &platformv1.TLSARecord{
			Name: name, Usage: 3, Selector: 1, MatchingType: 1, Data: "abcdef01", Ttl: 300,
		}}
	}
	return record
}

// TestDNSServiceServer_RelativeNameKeepsTheAbsoluteOne: in a call that names
// the zone, www.names.internal is relative to it and www.names.internal. is
// not, so they are two owners. Neither replaces the other, whichever is added
// first and in whatever letter case, and each is deleted by its own name.
func TestDNSServiceServer_RelativeNameKeepsTheAbsoluteOne(t *testing.T) {
	ctx := context.Background()
	const absolute = "www.names.internal."
	types := []platformv1.RecordType{
		platformv1.RecordType_RECORD_TYPE_A,
		platformv1.RecordType_RECORD_TYPE_AAAA,
		platformv1.RecordType_RECORD_TYPE_TLSA,
	}
	for _, recordType := range types {
		for _, relative := range []string{"www.names.internal", "WWW.Names.Internal"} {
			expanded := relative + "." + recordNameZone
			for _, order := range [][]string{{relative, absolute}, {absolute, relative}} {
				t.Run(recordType.String()+"/"+order[0]+" first", func(t *testing.T) {
					storage := quicbaas.NewMockStorage()
					require.NoError(t, storage.Start(ctx))
					service := newTenantDNSService(t, storage, "tenant-a")
					server := NewDNSServiceServer(service, testLogger())
					_, err := server.CreateZone(ctx, &platformv1.CreateZoneRequest{Name: recordNameZone, Ttl: 3600, Internal: true})
					require.NoError(t, err)
					names := func() []string {
						listed, err := server.ListRecords(ctx, &platformv1.ListRecordsRequest{ZoneName: recordNameZone, Type: recordType})
						require.NoError(t, err)
						found := []string{}
						for _, record := range listed.GetRecords() {
							if name := server.getRecordName(record); name != "ns1."+recordNameZone {
								found = append(found, name)
							}
						}
						return found
					}

					for _, name := range order {
						_, err := server.AddRecord(ctx, &platformv1.AddRecordRequest{
							ZoneName: recordNameZone, Record: sameValueRecord(recordType, name),
						})
						require.NoError(t, err)
					}
					assert.ElementsMatch(t, []string{expanded, absolute}, names())

					remove := func(name string) error {
						_, err := server.DeleteRecord(ctx, &platformv1.DeleteRecordRequest{
							ZoneName: recordNameZone, Type: recordType, Name: name,
						})
						return err
					}
					require.NoError(t, remove(absolute))
					assert.Equal(t, []string{expanded}, names())
					assert.Equal(t, codes.NotFound, status.Code(remove(absolute)), "the relative name is another owner")
					require.NoError(t, remove(relative))
					assert.Empty(t, names())
				})
			}
		}
	}
}
