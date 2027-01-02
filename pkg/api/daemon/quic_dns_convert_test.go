// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import (
	"testing"

	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

func TestCoverageFinalConvertToQUICRecord(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if convertToQUICRecord(nil, "A") != nil {
			t.Error("expected nil for nil input")
		}
	})

	t.Run("A_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.ARecord{Name: "example.com", Value: "1.2.3.4", TTL: 300}
		result := convertToQUICRecord(rec, "A")
		if result == nil || result.Name != "example.com" || result.Value != "1.2.3.4" {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("AAAA_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.AAAARecord{Name: "v6.example.com", Value: "::1", TTL: 600}
		result := convertToQUICRecord(rec, "AAAA")
		if result == nil || result.RecordType != "AAAA" {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("CNAME_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.CNAMERecord{Name: "www", Value: "example.com", TTL: 300}
		result := convertToQUICRecord(rec, "CNAME")
		if result == nil || result.Value != "example.com" {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("TXT_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.TXTRecord{Name: "_dmarc", Value: "v=DMARC1", TTL: 300}
		result := convertToQUICRecord(rec, "TXT")
		if result == nil || result.Value != "v=DMARC1" {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("MX_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.MXRecord{Name: "example.com", Value: "mail.example.com", TTL: 300, Priority: 10}
		result := convertToQUICRecord(rec, "MX")
		if result == nil || result.Priority != 10 {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("NS_record", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.NSRecord{Name: "example.com", Value: "ns1.example.com", TTL: 86400}
		result := convertToQUICRecord(rec, "NS")
		if result == nil || result.Value != "ns1.example.com" {
			t.Errorf("unexpected result: %+v", result)
		}
	})

	t.Run("unknown_type", func(t *testing.T) {
		t.Parallel()
		if convertToQUICRecord("not a record", "X") != nil {
			t.Error("expected nil for unknown type")
		}
	})
}

func TestCoverageFinalConvertInterfaceToQUICRecord(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if convertInterfaceToQUICRecord(nil) != nil {
			t.Error("expected nil for nil input")
		}
	})

	t.Run("A", func(t *testing.T) {
		t.Parallel()
		rec := &dnsentities.ARecord{Name: "host", Value: "198.18.0.1", TTL: 300}
		result := convertInterfaceToQUICRecord(rec)
		if result == nil || result.RecordType != "A" {
			t.Errorf("unexpected: %+v", result)
		}
	})

	t.Run("AAAA", func(t *testing.T) {
		t.Parallel()
		result := convertInterfaceToQUICRecord(&dnsentities.AAAARecord{Name: "h", Value: "::1", TTL: 60})
		if result == nil || result.RecordType != "AAAA" {
			t.Error("expected AAAA record")
		}
	})

	t.Run("CNAME", func(t *testing.T) {
		t.Parallel()
		result := convertInterfaceToQUICRecord(&dnsentities.CNAMERecord{Name: "w", Value: "x", TTL: 60})
		if result == nil || result.RecordType != "CNAME" {
			t.Error("expected CNAME record")
		}
	})

	t.Run("TXT", func(t *testing.T) {
		t.Parallel()
		result := convertInterfaceToQUICRecord(&dnsentities.TXTRecord{Name: "t", Value: "v", TTL: 60})
		if result == nil || result.RecordType != "TXT" {
			t.Error("expected TXT record")
		}
	})

	t.Run("MX", func(t *testing.T) {
		t.Parallel()
		result := convertInterfaceToQUICRecord(&dnsentities.MXRecord{Name: "m", Value: "mx", TTL: 60, Priority: 5})
		if result == nil || result.RecordType != "MX" || result.Priority != 5 {
			t.Error("expected MX record with priority 5")
		}
	})

	t.Run("NS", func(t *testing.T) {
		t.Parallel()
		result := convertInterfaceToQUICRecord(&dnsentities.NSRecord{Name: "n", Value: "ns", TTL: 60})
		if result == nil || result.RecordType != "NS" {
			t.Error("expected NS record")
		}
	})

	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		if convertInterfaceToQUICRecord(42) != nil {
			t.Error("expected nil for unknown type")
		}
	})
}

func TestCoverageFinalCountZoneRecords(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if countZoneRecords(nil) != 0 {
			t.Error("expected 0 for nil zone")
		}
	})

	t.Run("empty_zone", func(t *testing.T) {
		t.Parallel()
		zone := &dnsentities.Zone{}
		if countZoneRecords(zone) != 0 {
			t.Error("expected 0 for empty zone")
		}
	})

	t.Run("zone_with_records", func(t *testing.T) {
		t.Parallel()
		zone := &dnsentities.Zone{
			RecordSet: dnsentities.RecordSet{
				ARecords:    []*dnsentities.ARecord{{Name: "a", Value: "1.2.3.4"}},
				AAAARecords: []*dnsentities.AAAARecord{{Name: "aaaa", Value: "::1"}},
				MXRecords:   []*dnsentities.MXRecord{{Name: "mx", Value: "mail"}},
				SOARecord:   dnsentities.SOARecord{Name: "soa.example.com"},
			},
		}
		count := countZoneRecords(zone)
		if count != 4 { // 1 A + 1 AAAA + 1 MX + 1 SOA
			t.Errorf("expected 4, got %d", count)
		}
	})
}
