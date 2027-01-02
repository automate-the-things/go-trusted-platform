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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAddRecord_EqualAddressIsStoredOnce: the same address of the same name is
// one record, whose TTL is the last one given. Two addresses are two records.
func TestAddRecord_EqualAddressIsStoredOnce(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	add := func(name, kind, value string, ttl int) {
		require.NoError(t, svc.AddRecord(ctx, name, kind, value, ttl))
	}
	add("www.example.internal.", "A", "192.0.2.1", 300)
	add("www.example.internal.", "A", "192.0.2.2", 300)
	add("www.example.internal.", "AAAA", "2001:db8::1", 300)
	add("www.example.internal.", "AAAA", "2001:db8::2", 300)
	before := storedSerial(t, svc, serialZone)

	add("WWW.example.internal.", "A", "192.0.2.1", 300)
	add("WWW.example.internal.", "AAAA", "2001:DB8:0::1", 300)
	assert.Equal(t, before, storedSerial(t, svc, serialZone), "nothing changed")
	zone, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	require.Len(t, zone.RecordSet.ARecords, 3) // ns1 and the two of www
	require.Len(t, zone.RecordSet.AAAARecords, 2)

	add("www.example.internal.", "A", "192.0.2.1", 600)
	add("www.example.internal.", "AAAA", "2001:db8::1", 600)
	assert.Equal(t, before+2, storedSerial(t, svc, serialZone))
	zone, err = svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	require.Len(t, zone.RecordSet.ARecords, 3)
	assert.Equal(t, "192.0.2.1", zone.RecordSet.ARecords[1].Value)
	assert.Equal(t, uint32(600), zone.RecordSet.ARecords[1].TTL)
	assert.Equal(t, uint32(300), zone.RecordSet.ARecords[2].TTL)
	require.Len(t, zone.RecordSet.AAAARecords, 2)
	assert.Equal(t, uint32(600), zone.RecordSet.AAAARecords[0].TTL)
	assert.Equal(t, uint32(300), zone.RecordSet.AAAARecords[1].TTL)
}

// TestRegister_EqualAddressIsStoredOnce: a host that registers the same address
// again keeps one record and the zone its serial.
func TestRegister_EqualAddressIsStoredOnce(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, serialStart, serialZone)
	for range 2 {
		_, err := svc.Register(ctx, "device.example.internal", rfc1918TestAddr)
		require.NoError(t, err)
	}
	zone, err := svc.Zone(ctx, serialZone)
	require.NoError(t, err)
	assert.Len(t, zone.RecordSet.ARecords, 2) // ns1 and device
	assert.Equal(t, serialStart+1, zone.RecordSet.SOARecord.Serial)
}
