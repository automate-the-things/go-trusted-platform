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

// TestZone_AddTLSARecord_Once checks which records count as the same one.
func TestZone_AddTLSARecord_Once(t *testing.T) {
	base := TLSARecord{Name: "_443._tcp.www.example.com.", Usage: 2, Selector: 1, MatchingType: 1, Data: "abcdef01", TTL: 3600}

	tests := []struct {
		name   string
		change func(*TLSARecord)
		want   int
	}{
		{"same record", func(*TLSARecord) {}, 1},
		{"other TTL", func(r *TLSARecord) { r.TTL = 60 }, 1},
		{"data in upper case", func(r *TLSARecord) { r.Data = "ABCDEF01" }, 1},
		{"name in upper case", func(r *TLSARecord) { r.Name = "_443._TCP.WWW.example.com." }, 1},
		{"name relative to the zone", func(r *TLSARecord) { r.Name = "_443._tcp.www" }, 1},
		{"other name", func(r *TLSARecord) { r.Name = "_8443._tcp.www.example.com." }, 2},
		{"other usage", func(r *TLSARecord) { r.Usage = 3 }, 2},
		{"other selector", func(r *TLSARecord) { r.Selector = 0 }, 2},
		{"other matching type", func(r *TLSARecord) { r.MatchingType = 2 }, 2},
		{"other data", func(r *TLSARecord) { r.Data = "abcdef02" }, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first, second := base, base
			tt.change(&second)

			zone := &Zone{Name: "example.com."}
			zone.AddTLSARecord(&first)
			zone.AddTLSARecord(&second)

			require.Len(t, zone.RecordSet.TLSARecords, tt.want)
			assert.Equal(t, second, *zone.RecordSet.TLSARecords[tt.want-1])
		})
	}
}

// TestZone_AddTLSARecord_DropsStoredCopies checks that a zone stored with
// copies of a record holds one after the record is added again, with the other
// records and their order as they were.
func TestZone_AddTLSARecord_DropsStoredCopies(t *testing.T) {
	record := func(data string, ttl uint32) *TLSARecord {
		return &TLSARecord{Name: "_443._tcp.www.example.com.", Usage: 2, Selector: 1, MatchingType: 1, Data: data, TTL: ttl}
	}
	zone := &Zone{Name: "example.com."}
	zone.SetTLSARecords([]*TLSARecord{
		record("aa", 3600), record("bb", 3600), record("aa", 3600), record("AA", 60), record("cc", 3600),
	})

	zone.AddTLSARecord(record("aa", 7200))

	assert.Equal(t,
		[]*TLSARecord{record("aa", 7200), record("bb", 3600), record("cc", 3600)},
		zone.RecordSet.TLSARecords)
}
