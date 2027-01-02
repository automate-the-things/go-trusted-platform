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

package entities

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZone_OwnerIndex(t *testing.T) {
	tests := []struct {
		name  string
		held  []string
		given string
		want  int
	}{
		{"spelling given comes first", []string{"www", "www.example.com."}, "www.example.com.", 1},
		{"relative for full", []string{"mail", "www"}, "www.example.com.", 1},
		{"full for relative", []string{"mail", "www.example.com."}, "WWW", 1},
		{"apex", []string{"www", "@"}, "example.com.", 1},
		{"stored without the dot", []string{"www.example.com"}, "WWW.example.com.", 0},
		{"apex stored without the dot", []string{"example.com"}, "example.com.", 0},
		{"same owner before a name without the dot", []string{"www.example.com", "www"}, "www.example.com.", 1},
		{"relative name given", []string{"www.example.com."}, "www.example.com", -1},
		{"name outside the zone", []string{"www.badexample.com"}, "www.badexample.com.", -1},
		{"no such owner", []string{"www"}, "mail", -1},
		{"no records", nil, "www", -1},
	}
	for _, zoneName := range []string{"example.com", "example.com."} {
		zone := &Zone{Name: zoneName}
		for _, tc := range tests {
			t.Run(zoneName+"/"+tc.name, func(t *testing.T) {
				assert.Equal(t, tc.want, zone.OwnerIndex(tc.held, tc.given))
			})
		}
	}
}

// TestZone_RemoveRecord_AnySpelling: each Remove method deletes one record,
// by any spelling of its owner name, and leaves the others.
func TestZone_RemoveRecord_AnySpelling(t *testing.T) {
	for _, name := range []string{"www", "WWW.example.com."} {
		zone := &Zone{Name: "example.com.", RecordSet: RecordSet{
			ARecords:     []*ARecord{{Name: "mail"}, {Name: "www"}},
			AAAARecords:  []*AAAARecord{{Name: "mail"}, {Name: "www"}},
			CNAMERecords: []*CNAMERecord{{Name: "mail"}, {Name: "www"}},
			MXRecords:    []*MXRecord{{Name: "mail"}, {Name: "www"}},
			NSRecords:    []*NSRecord{{Name: "mail"}, {Name: "www"}},
			SRVRecords:   []*SRVRecord{{Name: "mail"}, {Name: "www"}},
			TXTRecords:   []*TXTRecord{{Name: "mail"}, {Name: "www"}},
			CAARecords:   []*CAARecord{{Name: "mail"}, {Name: "www"}},
			TLSARecords:  []*TLSARecord{{Name: "mail"}, {Name: "www"}},
		}}
		for _, remove := range []func(string){
			zone.RemoveARecord, zone.RemoveAAAARecord, zone.RemoveCNAMERecord, zone.RemoveMXRecord, zone.RemoveNSRecord,
			zone.RemoveSRVRecord, zone.RemoveTXTRecord, zone.RemoveCAARecord, zone.RemoveTLSARecord,
		} {
			remove(name)
		}
		rs := zone.RecordSet
		require.Equal(t, []int{1, 1, 1, 1, 1, 1, 1, 1, 1}, []int{
			len(rs.ARecords), len(rs.AAAARecords), len(rs.CNAMERecords), len(rs.MXRecords), len(rs.NSRecords),
			len(rs.SRVRecords), len(rs.TXTRecords), len(rs.CAARecords), len(rs.TLSARecords),
		}, name)
		for _, left := range []string{
			rs.ARecords[0].Name, rs.AAAARecords[0].Name, rs.CNAMERecords[0].Name, rs.MXRecords[0].Name, rs.NSRecords[0].Name,
			rs.SRVRecords[0].Name, rs.TXTRecords[0].Name, rs.CAARecords[0].Name, rs.TLSARecords[0].Name,
		} {
			assert.Equal(t, "mail", left)
		}
	}
}
