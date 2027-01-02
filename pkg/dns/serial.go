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
	"maps"
	"math"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/miekg/dns"
)

// nextSerial returns the SOA serial that follows serial. 1 follows the highest
// one: 0 is left out, because it reads as a serial that was not set.
func nextSerial(serial uint32) uint32 {
	if serial == math.MaxUint32 {
		return 1
	}
	return serial + 1
}

// serialNewer reports whether a secondary that holds serial held takes serial
// given as newer (RFC 1982 §3.2). A given 0 is a serial that was not set.
func serialNewer(given, held uint32) bool {
	distance := given - held
	return given != 0 && distance != 0 && distance < 1<<31
}

// carryStoredSerial sets the serial zone is to be saved with, from the zone
// stored under its ID. A newer serial the caller set is kept. Otherwise zone
// takes the stored serial, raised by one when zone changes the data a
// secondary transfers. A zone that is not stored keeps its serial, and found
// is false. An error means the stored zone could not be read, and zone must not
// be saved.
func carryStoredSerial(ctx context.Context, zones dao.ZoneDAO, zone *entities.Zone) (found bool, err error) {
	stored, err := readStoredZone(ctx, zones, zone.ID)
	if isConfirmedMiss(err) {
		return false, nil
	}
	if err != nil {
		return false, &ZoneError{Op: "read the stored serial of", Zone: zone.Name, Err: err}
	}

	held := stored.RecordSet.SOARecord.Serial
	soa := &zone.RecordSet.SOARecord
	if serialNewer(soa.Serial, held) {
		return true, nil
	}
	soa.Serial = held
	if !maps.Equal(transferredData(stored), transferredData(zone)) {
		soa.Serial = nextSerial(held)
	}
	return true, nil
}

// transferredData returns the set of records a transfer of zone holds, without
// the SOA serial and without the signatures and denial records, which signing
// makes anew each time.
func transferredData(zone *entities.Zone) map[string]struct{} {
	data := make(map[string]struct{})
	for _, rr := range BuildZoneTransfer(zone) {
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
			continue
		}
		rr = dns.Copy(rr)
		rr.Header().Name = dns.CanonicalName(rr.Header().Name)
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Serial = 0
		}
		data[recordKey(rr)] = struct{}{}
	}
	return data
}

// recordKey returns the wire form of rr, which is the same for two spellings
// of one value, or its text when rr has no wire form.
func recordKey(rr dns.RR) string {
	wire := make([]byte, dns.Len(rr))
	n, err := dns.PackRR(rr, wire, 0, nil, false)
	if err != nil {
		return rr.String()
	}
	return string(wire[:n])
}
