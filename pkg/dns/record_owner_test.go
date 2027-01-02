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

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addressesOf lists the A records of serialZone the service did not start with
// as "owner value".
func addressesOf(t *testing.T, svc *Service) []string {
	t.Helper()
	zone, err := svc.Zone(context.Background(), serialZone)
	require.NoError(t, err)
	found := []string{}
	for _, rec := range zone.RecordSet.ARecords {
		if rec.Name != "ns1."+serialZone {
			found = append(found, rec.Name+" "+rec.Value)
		}
	}
	return found
}

// storeAddress stores an A record under the spelling given, past the service.
func storeAddress(t *testing.T, svc *Service, name, value string) {
	t.Helper()
	require.NoError(t, svc.ChangeZone(context.Background(), serialZone, func(zone *entities.Zone) error {
		zone.RecordSet.ARecords = append(zone.RecordSet.ARecords,
			&entities.ARecord{Name: name, Value: value, TTL: 300})
		return nil
	}))
}

// TestRecord_KeepsItsNameAfterRegistration: a record an operator added stays
// readable and deletable by its name after the host registers the same address.
func TestRecord_KeepsItsNameAfterRegistration(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"device.example.internal.", "device.example.internal", "Device.Example.Internal."} {
		t.Run(name, func(t *testing.T) {
			svc := newSerialService(t, 7, serialZone)
			require.NoError(t, svc.AddRecord(ctx, "device.example.internal.", "A", rfc1918TestAddr, 300))
			_, err := svc.Register(ctx, "device.example.internal", rfc1918TestAddr)
			require.NoError(t, err)
			require.Len(t, addressesOf(t, svc), 1)

			rec, err := svc.GetRecord(ctx, name, "A")
			require.NoError(t, err)
			assert.Equal(t, rfc1918TestAddr, rec.(*entities.ARecord).Value)
			require.NoError(t, svc.DeleteRecord(ctx, name, "A"))
			assert.Empty(t, addressesOf(t, svc))

			require.NoError(t, svc.AddRecord(ctx, name, "A", rfc1918TestAddr, 300))
			require.Len(t, addressesOf(t, svc), 1)
			require.NoError(t, svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
				zone.RemoveARecord(dns.Fqdn(name))
				return nil
			}))
			assert.Empty(t, addressesOf(t, svc))
		})
	}
}

// TestAddRecord_TrailingDotIsNoSecondOwner: a name with and without its
// trailing dot is one owner, also when the first was stored without the dot.
func TestAddRecord_TrailingDotIsNoSecondOwner(t *testing.T) {
	ctx := context.Background()
	const dotted, undotted = "www.example.internal.", "www.example.internal"

	for _, names := range [][2]string{{dotted, undotted}, {undotted, dotted}, {undotted, undotted}} {
		svc := newSerialService(t, 7, serialZone)
		require.NoError(t, svc.AddRecord(ctx, names[0], "A", "192.0.2.5", 300))
		require.NoError(t, svc.AddRecord(ctx, names[1], "A", "192.0.2.5", 600))
		assert.Equal(t, []string{dotted + " 192.0.2.5"}, addressesOf(t, svc), "added as %v", names)
		result, err := svc.Resolve(ctx, dotted, "A")
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.5"}, result)
	}

	for _, name := range []string{dotted, undotted} {
		svc := newSerialService(t, 7, serialZone)
		storeAddress(t, svc, undotted, "192.0.2.5")
		require.NoError(t, svc.AddRecord(ctx, name, "A", "192.0.2.5", 300))
		assert.Equal(t, []string{dotted + " 192.0.2.5"}, addressesOf(t, svc), "added as %s", name)
	}
}

// TestRecord_StoredWithoutTheDotStaysReachable: a record stored under a full
// name without its trailing dot is found and deleted by either spelling, and a
// caller that gives the stored spelling gets that record, not another one of
// the same owner.
func TestRecord_StoredWithoutTheDotStaysReachable(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"www.example.internal.", "www.example.internal"} {
		svc := newSerialService(t, 7, serialZone)
		storeAddress(t, svc, "www.example.internal", "192.0.2.5")
		rec, err := svc.GetRecord(ctx, name, "A")
		require.NoError(t, err, name)
		assert.Equal(t, "192.0.2.5", rec.(*entities.ARecord).Value)
		require.NoError(t, svc.DeleteRecord(ctx, name, "A"), name)
		assert.Empty(t, addressesOf(t, svc))
	}

	svc := newSerialService(t, 7, serialZone)
	storeAddress(t, svc, "www", "192.0.2.4")
	storeAddress(t, svc, "www.example.internal", "192.0.2.5")
	require.NoError(t, svc.DeleteRecord(ctx, "www.example.internal", "A"))
	assert.Equal(t, []string{"www 192.0.2.4"}, addressesOf(t, svc))
}

// TestZoneScopedName_StaysRelative: in a call that names the zone, a name
// without a trailing dot is relative to the zone, whatever it ends in.
func TestZoneScopedName_StaysRelative(t *testing.T) {
	ctx := context.Background()
	svc := newSerialService(t, 7, serialZone)
	require.NoError(t, svc.AddRecord(ctx, "www.example.internal.", "A", "192.0.2.5", 300))
	require.NoError(t, svc.ChangeZone(ctx, serialZone, func(zone *entities.Zone) error {
		zone.AddARecord(&entities.ARecord{Name: "www.example.internal", Value: "192.0.2.5", TTL: 300})
		return nil
	}))
	assert.Equal(t, []string{"www.example.internal. 192.0.2.5", "www.example.internal 192.0.2.5"}, addressesOf(t, svc))
}
