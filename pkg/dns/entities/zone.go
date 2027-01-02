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
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// Zone represents a DNS zone with its records and optional per-zone DNSSEC key configuration.
// KSK and ZSK fields allow per-zone key overrides using the standard KeyConfig pattern.
// When nil, the global DNSSECConfig defaults are used for zone signing.
type Zone struct {
	ID          uint64            `json:"id" yaml:"id" mapstructure:"id"`
	Name        string            `json:"name" yaml:"name" mapstructure:"name" index:"unique,ci"`
	TenantID    string            `json:"tenant_id" yaml:"tenant_id" mapstructure:"tenant_id" index:"true"`
	TTL         uint32            `json:"ttl" yaml:"ttl" mapstructure:"ttl"`
	KSK         *common.KeyConfig `json:"ksk,omitempty" yaml:"ksk,omitempty" mapstructure:"ksk"`
	ZSK         *common.KeyConfig `json:"zsk,omitempty" yaml:"zsk,omitempty" mapstructure:"zsk"`
	RecordSet   RecordSet         `json:"records" yaml:"records" mapstructure:"records"`
	Description string            `json:"description" yaml:"description" mapstructure:"description"`
	Internal    bool              `json:"internal" yaml:"internal" mapstructure:"internal"`
	CreatedAt   time.Time         `json:"created_at" yaml:"created_at" mapstructure:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at" yaml:"updated_at" mapstructure:"updated_at"`
	// PendingAddressRecords lists the template address records held back
	// because their public address was not configured, as "A/<name>" and
	// "AAAA/<name>" keys. Only these are restored once an address is set,
	// so records an operator deleted or replaced stay as the operator left
	// them.
	PendingAddressRecords []string `json:"pending_address_records,omitempty" yaml:"pending_address_records,omitempty" mapstructure:"pending_address_records,omitempty"`
}

func (z *Zone) SetEntityID(id uint64) {
	z.ID = id
}

func (z *Zone) EntityID() uint64 {
	return z.ID
}

// IsOwnedBy returns true if the zone belongs to the specified tenant.
func (z *Zone) IsOwnedBy(tenantID string) bool {
	return z.TenantID == tenantID
}

// ARecord methods
func (z *Zone) SetARecords(records []*ARecord) {
	z.RecordSet.ARecords = records
}

// AddARecord adds an A record to the zone. The zone holds one A record for an
// owner name and address: record takes the place of the one the zone already
// holds, with record's TTL, and any further copy of it is dropped.
func (z *Zone) AddARecord(record *ARecord) {
	z.RecordSet.ARecords = addOnce(z.RecordSet.ARecords, record, func(held *ARecord) bool {
		return z.holdsOwner(held.Name, record.Name) && sameAddress(held.Value, record.Value)
	})
}

// addOnce returns records with record in the place of the first one same
// selects and without the others it selects, or at the end when there is none.
func addOnce[T any](records []*T, record *T, same func(held *T) bool) []*T {
	result := make([]*T, 0, len(records)+1)
	added := false
	for _, held := range records {
		if !same(held) {
			result = append(result, held)
			continue
		}
		if !added {
			result = append(result, record)
			added = true
		}
	}
	if !added {
		result = append(result, record)
	}
	return result
}

// sameAddress reports whether two record values are the same IP address, in
// whatever form each is written. A value that is not an address, as a macro
// of a zone template, is compared as text.
func sameAddress(a, b string) bool {
	if a == b {
		return true
	}
	first, second := net.ParseIP(a), net.ParseIP(b)
	return first != nil && first.Equal(second)
}

// AAAARecord methods
func (z *Zone) SetAAAARecords(records []*AAAARecord) {
	z.RecordSet.AAAARecords = records
}

// AddAAAARecord adds an AAAA record to the zone as AddARecord adds an A record.
func (z *Zone) AddAAAARecord(record *AAAARecord) {
	z.RecordSet.AAAARecords = addOnce(z.RecordSet.AAAARecords, record, func(held *AAAARecord) bool {
		return z.holdsOwner(held.Name, record.Name) && sameAddress(held.Value, record.Value)
	})
}

// CNAMERecord methods
func (z *Zone) SetCNAMERecords(records []*CNAMERecord) {
	z.RecordSet.CNAMERecords = records
}

func (z *Zone) AddCNAMERecord(record *CNAMERecord) {
	z.RecordSet.CNAMERecords = append(z.RecordSet.CNAMERecords, record)
}

// DNSKEYRecord methods
func (z *Zone) SetDNSKEYRecords(records []*DNSKEYRecord) {
	z.RecordSet.DNSKEYRecords = records
}

func (z *Zone) AddDNSKEYRecord(record *DNSKEYRecord) {
	z.RecordSet.DNSKEYRecords = append(z.RecordSet.DNSKEYRecords, record)
}

// DSRecord methods
func (z *Zone) SetDSRecords(records []*DSRecord) {
	z.RecordSet.DSRecords = records
}

func (z *Zone) AddDSRecord(record *DSRecord) {
	z.RecordSet.DSRecords = append(z.RecordSet.DSRecords, record)
}

// MXRecord methods
func (z *Zone) SetMXRecords(records []*MXRecord) {
	z.RecordSet.MXRecords = records
}

func (z *Zone) AddMXRecord(record *MXRecord) {
	z.RecordSet.MXRecords = append(z.RecordSet.MXRecords, record)
}

// NSRecord methods
func (z *Zone) SetNSRecords(records []*NSRecord) {
	z.RecordSet.NSRecords = records
}

func (z *Zone) AddNSRecord(record *NSRecord) {
	z.RecordSet.NSRecords = append(z.RecordSet.NSRecords, record)
}

// RRSIGRecord methods
func (z *Zone) SetRRSIGRecords(records []*RRSIGRecord) {
	z.RecordSet.RRSIGRecords = records
}

func (z *Zone) AddRRSIGRecord(record *RRSIGRecord) {
	z.RecordSet.RRSIGRecords = append(z.RecordSet.RRSIGRecords, record)
}

// SOARecord methods
func (z *Zone) SetSOARecord(record SOARecord) {
	z.RecordSet.SOARecord = record
}

// SRVRecord methods
func (z *Zone) SetSRVRecords(records []*SRVRecord) {
	z.RecordSet.SRVRecords = records
}

func (z *Zone) AddSRVRecord(record *SRVRecord) {
	z.RecordSet.SRVRecords = append(z.RecordSet.SRVRecords, record)
}

// TXTRecord methods
func (z *Zone) SetTXTRecords(records []*TXTRecord) {
	z.RecordSet.TXTRecords = records
}

func (z *Zone) AddTXTRecord(record *TXTRecord) {
	z.RecordSet.TXTRecords = append(z.RecordSet.TXTRecords, record)
}

// removeOwned returns records without the one OwnerIndex selects for name.
func removeOwned[T any](z *Zone, records []*T, name string, ownerOf func(*T) string) []*T {
	names := make([]string, 0, len(records))
	for _, record := range records {
		names = append(names, ownerOf(record))
	}
	i := z.OwnerIndex(names, name)
	if i < 0 {
		return records
	}
	return append(records[:i], records[i+1:]...)
}

// The Remove methods delete the one record OwnerIndex selects for a name. The
// DNSSEC types are written by signing and compare the name as it is stored.
func (z *Zone) RemoveARecord(name string) {
	z.RecordSet.ARecords = removeOwned(z, z.RecordSet.ARecords, name, func(r *ARecord) string { return r.Name })
}

func (z *Zone) RemoveAAAARecord(name string) {
	z.RecordSet.AAAARecords = removeOwned(z, z.RecordSet.AAAARecords, name, func(r *AAAARecord) string { return r.Name })
}

func (z *Zone) RemoveCNAMERecord(name string) {
	z.RecordSet.CNAMERecords = removeOwned(z, z.RecordSet.CNAMERecords, name, func(r *CNAMERecord) string { return r.Name })
}

func (z *Zone) RemoveDNSKEYRecord(name string) {
	for i, record := range z.RecordSet.DNSKEYRecords {
		if record.Name == name {
			z.RecordSet.DNSKEYRecords = append(z.RecordSet.DNSKEYRecords[:i], z.RecordSet.DNSKEYRecords[i+1:]...)
			break
		}
	}
}

func (z *Zone) RemoveDSRecord(name string) {
	for i, record := range z.RecordSet.DSRecords {
		if record.Name == name {
			z.RecordSet.DSRecords = append(z.RecordSet.DSRecords[:i], z.RecordSet.DSRecords[i+1:]...)
			break
		}
	}
}

func (z *Zone) RemoveMXRecord(name string) {
	z.RecordSet.MXRecords = removeOwned(z, z.RecordSet.MXRecords, name, func(r *MXRecord) string { return r.Name })
}

func (z *Zone) RemoveNSRecord(name string) {
	z.RecordSet.NSRecords = removeOwned(z, z.RecordSet.NSRecords, name, func(r *NSRecord) string { return r.Name })
}

func (z *Zone) RemoveRRSIGRecord(name string) {
	for i, record := range z.RecordSet.RRSIGRecords {
		if record.SignerName == name {
			z.RecordSet.RRSIGRecords = append(z.RecordSet.RRSIGRecords[:i], z.RecordSet.RRSIGRecords[i+1:]...)
			break
		}
	}
}

func (z *Zone) RemoveSRVRecord(name string) {
	z.RecordSet.SRVRecords = removeOwned(z, z.RecordSet.SRVRecords, name, func(r *SRVRecord) string { return r.Name })
}

func (z *Zone) RemoveTXTRecord(name string) {
	z.RecordSet.TXTRecords = removeOwned(z, z.RecordSet.TXTRecords, name, func(r *TXTRecord) string { return r.Name })
}

// CAARecord methods

// SetCAARecords sets the CAA records for the zone.
func (z *Zone) SetCAARecords(records []*CAARecord) {
	z.RecordSet.CAARecords = records
}

// AddCAARecord adds a CAA record to the zone.
func (z *Zone) AddCAARecord(record *CAARecord) {
	z.RecordSet.CAARecords = append(z.RecordSet.CAARecords, record)
}

// RemoveCAARecord removes a CAA record from the zone by name.
func (z *Zone) RemoveCAARecord(name string) {
	z.RecordSet.CAARecords = removeOwned(z, z.RecordSet.CAARecords, name, func(r *CAARecord) string { return r.Name })
}

// TLSARecord methods

// SetTLSARecords sets the TLSA records for the zone.
func (z *Zone) SetTLSARecords(records []*TLSARecord) {
	z.RecordSet.TLSARecords = records
}

// AddTLSARecord adds a TLSA record to the zone. The zone holds one TLSA record
// for an owner name and association: record takes the place of the one the zone
// already holds, with record's TTL, and any further copy of it is dropped.
func (z *Zone) AddTLSARecord(record *TLSARecord) {
	z.RecordSet.TLSARecords = addOnce(z.RecordSet.TLSARecords, record, func(held *TLSARecord) bool {
		return z.holdsOwner(held.Name, record.Name) && held.SameAssociation(record)
	})
}

// SameAssociation reports whether two TLSA records carry the same association:
// usage, selector, matching type and data. The data is hexadecimal, so its
// letter case does not count.
func (r *TLSARecord) SameAssociation(other *TLSARecord) bool {
	return r.Usage == other.Usage &&
		r.Selector == other.Selector &&
		r.MatchingType == other.MatchingType &&
		strings.EqualFold(r.Data, other.Data)
}

// SameOwner reports whether two record names of the zone are the same owner
// name. A name without a trailing dot is relative to the zone, an empty name
// or "@" is the zone itself, and letter case does not count (RFC 4343 §3).
func (z *Zone) SameOwner(a, b string) bool {
	return strings.EqualFold(z.absoluteName(a), z.absoluteName(b))
}

// OwnerIndex returns the index of the owner name in names that name denotes,
// or -1 when there is none. names are record names as the zone stores them. The
// spelling given comes first, then another spelling of the same owner
// (SameOwner), then a full name that was stored without its trailing dot.
func (z *Zone) OwnerIndex(names []string, name string) int {
	if i := slices.Index(names, name); i >= 0 {
		return i
	}
	if i := slices.IndexFunc(names, func(held string) bool { return z.SameOwner(held, name) }); i >= 0 {
		return i
	}
	return slices.IndexFunc(names, func(held string) bool { return z.isUndotted(held, name) })
}

// holdsOwner reports whether held, a record name as the zone stores it, is the
// owner name: the same owner, or the full name stored without its trailing dot.
func (z *Zone) holdsOwner(held, name string) bool {
	return z.SameOwner(held, name) || z.isUndotted(held, name)
}

// isUndotted reports whether held is the full name of this zone that name
// writes with its trailing dot, stored without that dot.
func (z *Zone) isUndotted(held, name string) bool {
	full, dotted := strings.CutSuffix(name, ".")
	if !dotted || !strings.EqualFold(held, full) {
		return false
	}
	apex := strings.ToLower(strings.TrimRight(z.Name, "."))
	full = strings.ToLower(full)
	return full == apex || strings.HasSuffix(full, "."+apex)
}

// absoluteName resolves a record name against the zone's name. The result has
// no trailing dot.
func (z *Zone) absoluteName(name string) string {
	switch {
	case name == "" || name == "@":
		name = z.Name
	case !strings.HasSuffix(name, "."):
		name += "." + z.Name
	}
	return strings.TrimRight(name, ".")
}

// RemoveTLSARecord removes a TLSA record from the zone by name.
func (z *Zone) RemoveTLSARecord(name string) {
	z.RecordSet.TLSARecords = removeOwned(z, z.RecordSet.TLSARecords, name, func(r *TLSARecord) string { return r.Name })
}

// NSECRecord methods

// SetNSECRecords sets the NSEC records for the zone.
func (z *Zone) SetNSECRecords(records []*NSECRecord) {
	z.RecordSet.NSECRecords = records
}

// AddNSECRecord adds an NSEC record to the zone.
func (z *Zone) AddNSECRecord(record *NSECRecord) {
	z.RecordSet.NSECRecords = append(z.RecordSet.NSECRecords, record)
}

// RemoveNSECRecord removes an NSEC record from the zone by name.
func (z *Zone) RemoveNSECRecord(name string) {
	for i, record := range z.RecordSet.NSECRecords {
		if record.Name == name {
			z.RecordSet.NSECRecords = append(z.RecordSet.NSECRecords[:i], z.RecordSet.NSECRecords[i+1:]...)
			break
		}
	}
}

// NSEC3Record methods

// SetNSEC3Records sets the NSEC3 records for the zone.
func (z *Zone) SetNSEC3Records(records []*NSEC3Record) {
	z.RecordSet.NSEC3Records = records
}

// AddNSEC3Record adds an NSEC3 record to the zone.
func (z *Zone) AddNSEC3Record(record *NSEC3Record) {
	z.RecordSet.NSEC3Records = append(z.RecordSet.NSEC3Records, record)
}

// RemoveNSEC3Record removes an NSEC3 record from the zone by name.
func (z *Zone) RemoveNSEC3Record(name string) {
	for i, record := range z.RecordSet.NSEC3Records {
		if record.Name == name {
			z.RecordSet.NSEC3Records = append(z.RecordSet.NSEC3Records[:i], z.RecordSet.NSEC3Records[i+1:]...)
			break
		}
	}
}

// NSEC3PARAMRecord methods

// SetNSEC3PARAMRecords sets the NSEC3PARAM records for the zone.
func (z *Zone) SetNSEC3PARAMRecords(records []*NSEC3PARAMRecord) {
	z.RecordSet.NSEC3PARAMRecords = records
}

// AddNSEC3PARAMRecord adds an NSEC3PARAM record to the zone.
func (z *Zone) AddNSEC3PARAMRecord(record *NSEC3PARAMRecord) {
	z.RecordSet.NSEC3PARAMRecords = append(z.RecordSet.NSEC3PARAMRecords, record)
}

// RemoveNSEC3PARAMRecord removes an NSEC3PARAM record from the zone by name.
func (z *Zone) RemoveNSEC3PARAMRecord(name string) {
	for i, record := range z.RecordSet.NSEC3PARAMRecords {
		if record.Name == name {
			z.RecordSet.NSEC3PARAMRecords = append(z.RecordSet.NSEC3PARAMRecords[:i], z.RecordSet.NSEC3PARAMRecords[i+1:]...)
			break
		}
	}
}
