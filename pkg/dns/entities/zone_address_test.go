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

// TestZone_AddARecordReplacesEveryCopy: a zone that already holds a record
// twice, under its relative and its absolute name, holds it once after the
// add, in the place of the first.
func TestZone_AddARecordReplacesEveryCopy(t *testing.T) {
	zone := &Zone{Name: "example.internal."}
	zone.SetARecords([]*ARecord{
		{Name: "www", Value: "192.0.2.1", TTL: 300},
		{Name: "www", Value: "192.0.2.2", TTL: 300},
		{Name: "www.example.internal.", Value: "192.0.2.1", TTL: 300},
		{Name: "mail", Value: "192.0.2.1", TTL: 300},
	})
	zone.AddARecord(&ARecord{Name: "www", Value: "192.0.2.1", TTL: 600})

	require.Len(t, zone.RecordSet.ARecords, 3)
	assert.Equal(t, &ARecord{Name: "www", Value: "192.0.2.1", TTL: 600}, zone.RecordSet.ARecords[0])
	assert.Equal(t, "192.0.2.2", zone.RecordSet.ARecords[1].Value)
	assert.Equal(t, "mail", zone.RecordSet.ARecords[2].Name)
}

// TestZone_AddARecordComparesMacrosAsText: a template macro is equal only to
// itself.
func TestZone_AddARecordComparesMacrosAsText(t *testing.T) {
	zone := &Zone{Name: "example.internal."}
	for _, value := range []string{"${PUBLIC_IPv4}", "${PRIVATE_IPv4}", "${PUBLIC_IPv4}"} {
		zone.AddARecord(&ARecord{Name: "www", Value: value, TTL: 300})
	}
	assert.Len(t, zone.RecordSet.ARecords, 2)
}

// TestZone_AddAAAARecordComparesTheAddress: two ways to write one IPv6 address
// are one record.
func TestZone_AddAAAARecordComparesTheAddress(t *testing.T) {
	zone := &Zone{Name: "example.internal."}
	zone.AddAAAARecord(&AAAARecord{Name: "www", Value: "2001:db8::1", TTL: 300})
	zone.AddAAAARecord(&AAAARecord{Name: "www", Value: "2001:0DB8:0:0::1", TTL: 600})
	zone.AddAAAARecord(&AAAARecord{Name: "www", Value: "2001:db8::2", TTL: 300})

	require.Len(t, zone.RecordSet.AAAARecords, 2)
	assert.Equal(t, uint32(600), zone.RecordSet.AAAARecords[0].TTL)
}
