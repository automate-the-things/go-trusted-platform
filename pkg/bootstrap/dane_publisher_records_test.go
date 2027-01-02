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

package bootstrap

import (
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"testing"

	dnsconfig "github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// PublishRecords writes pre-derived TLSA records verbatim and re-signs the zone
// once. It must perform NO cert derivation.
func TestPublishRecords_WritesAndResigns(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	svc.zones["example.com."] = &entities.Zone{Name: "example.com."}

	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	records := []*entities.TLSARecord{
		{Name: "_443._tcp.host.example.com.", Usage: 2, Selector: 1, MatchingType: 1, Data: "aabbcc", TTL: 3600},
		{Name: "_443._tcp.host.example.com.", Usage: 3, Selector: 1, MatchingType: 1, Data: "ddeeff", TTL: 3600},
	}

	if err := publisher.PublishRecords(ctx, "example.com.", records); err != nil {
		t.Fatalf("PublishRecords: %v", err)
	}

	if len(svc.addedRecords) != 2 {
		t.Fatalf("expected 2 records written, got %d", len(svc.addedRecords))
	}
	// Data must be taken verbatim (no derivation).
	if svc.addedRecords[0].Data != "aabbcc" || svc.addedRecords[1].Data != "ddeeff" {
		t.Fatalf("records were not written verbatim: %+v", svc.addedRecords)
	}
	if svc.saveSignCalls != 1 {
		t.Errorf("expected exactly 1 SaveAndSign call, got %d", svc.saveSignCalls)
	}
}

// An empty record set is a no-op: no writes, no re-sign.
func TestPublishRecords_EmptyNoOp(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	if err := publisher.PublishRecords(ctx, "example.com.", nil); err != nil {
		t.Fatalf("PublishRecords(nil): %v", err)
	}
	if len(svc.addedRecords) != 0 || svc.saveSignCalls != 0 {
		t.Fatalf("empty publish must be a no-op, got %d records / %d resigns",
			len(svc.addedRecords), svc.saveSignCalls)
	}
}

// A failed record write surfaces ErrDANEPublishFailed and aborts before re-sign.
func TestPublishRecords_AddError(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	svc.addErr = errors.New("write boom")
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	records := []*entities.TLSARecord{{Name: "_443._tcp.h.example.com.", Data: "aa", TTL: 1}}
	err := publisher.PublishRecords(ctx, "example.com.", records)
	if err == nil {
		t.Fatal("expected error from AddTLSARecord failure, got nil")
	}
	var pubErr ErrDANEPublishFailed
	if !errors.As(err, &pubErr) {
		t.Fatalf("expected ErrDANEPublishFailed, got %T: %v", err, err)
	}
	if svc.saveSignCalls != 0 {
		t.Errorf("re-sign must not run after a write failure, got %d calls", svc.saveSignCalls)
	}
}

// A SaveAndSign failure surfaces ErrDANEPublishFailed.
func TestPublishRecords_SaveAndSignError(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	svc.zones["example.com."] = &entities.Zone{Name: "example.com."}
	svc.saveSignErr = errors.New("sign boom")
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	records := []*entities.TLSARecord{{Name: "_443._tcp.h.example.com.", Data: "aa", TTL: 1}}
	err := publisher.PublishRecords(ctx, "example.com.", records)
	if err == nil {
		t.Fatal("expected error from SaveAndSign failure, got nil")
	}
	var pubErr ErrDANEPublishFailed
	if !errors.As(err, &pubErr) {
		t.Fatalf("expected ErrDANEPublishFailed, got %T: %v", err, err)
	}
}

// A missing zone (Zone lookup error) surfaces ErrDANEPublishFailed.
func TestPublishRecords_ZoneNotFound(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	// AddTLSARecord is allowed to succeed by pre-seeding nothing? The test
	// double fails AddTLSARecord on missing zone, so seed it then force Zone
	// to fail to isolate the Zone-lookup branch.
	svc.zones["example.com."] = &entities.Zone{Name: "example.com."}
	svc.zoneErr = errors.New("zone lookup boom")
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	records := []*entities.TLSARecord{{Name: "_443._tcp.h.example.com.", Data: "aa", TTL: 1}}
	err := publisher.PublishRecords(ctx, "example.com.", records)
	if err == nil {
		t.Fatal("expected error from Zone lookup failure, got nil")
	}
	var pubErr ErrDANEPublishFailed
	if !errors.As(err, &pubErr) {
		t.Fatalf("expected ErrDANEPublishFailed, got %T: %v", err, err)
	}
}

// Publishing again for a certificate renewed under the same CA leaves the zone
// with the TLSA record it had. The records go through the platform's DNS
// service, which holds that rule.
func TestPublishRecords_RenewalKeepsOneRecord(t *testing.T) {
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	if err := storage.Start(ctx); err != nil {
		t.Fatalf("start the store: %v", err)
	}
	svc, err := dnsconfig.NewService(&dnsconfig.Params{
		TenantID:  "platform",
		Config:    &dnsconfig.Config{},
		Datastore: dnsconfig.NewDatastore(storage, daneTestLogger()),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.CreateZone(ctx, "example.com."); err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	stored := func() []*entities.TLSARecord {
		t.Helper()
		zone, err := svc.Zone(ctx, "example.com.")
		if err != nil {
			t.Fatalf("Zone: %v", err)
		}
		return zone.RecordSet.TLSARecords
	}

	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())
	ca := testCert(t, "Test CA", true)
	issue := func() {
		t.Helper()
		leaf := testCert(t, "host.example.com", false)
		if err := publisher.PublishForCertificate(ctx, leaf, ca, "host.example.com", 443, "example.com."); err != nil {
			t.Fatalf("PublishForCertificate: %v", err)
		}
	}

	issue()
	first := stored()
	if len(first) != 1 {
		t.Fatalf("expected 1 record after the first issue, got %d", len(first))
	}

	issue()
	again := *first[0]
	if err := publisher.PublishRecords(ctx, "example.com.", []*entities.TLSARecord{&again}); err != nil {
		t.Fatalf("PublishRecords: %v", err)
	}
	if renewed := stored(); !reflect.DeepEqual(first, renewed) {
		t.Fatalf("the renewal changed the TLSA records: had %d, now %d", len(first), len(renewed))
	}
}

// A renewal under a new CA adds the record of that CA beside the one the zone
// holds. Copies of a record stored earlier become one when it is published
// again, and publishing a record the zone holds keeps the serial.
func TestPublishForCertificate_NewCAAddsItsRecord(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	zone := &entities.Zone{Name: "example.com."}
	zone.RecordSet.SOARecord.Serial = 7
	svc.zones[zone.Name] = zone
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())
	leaf := testCert(t, "host.example.com", false)
	publish := func(ca *x509.Certificate, want int) {
		t.Helper()
		if err := publisher.PublishForCertificate(ctx, leaf, ca, "host.example.com", 443, zone.Name); err != nil {
			t.Fatalf("PublishForCertificate: %v", err)
		}
		if got := len(zone.RecordSet.TLSARecords); got != want {
			t.Fatalf("TLSA records = %d, want %d", got, want)
		}
	}

	oldCA, newCA := testCert(t, "Old CA", true), testCert(t, "New CA", true)
	publish(oldCA, 1)
	held := zone.RecordSet.TLSARecords[0]
	first, second := *held, *held
	zone.SetTLSARecords([]*entities.TLSARecord{held, &first, &second})

	publish(oldCA, 1)
	if serial := zone.RecordSet.SOARecord.Serial; serial != 7 {
		t.Errorf("serial = %d after the same record was published again, want 7", serial)
	}
	publish(newCA, 2)
	records := zone.RecordSet.TLSARecords
	if !records[0].SameAssociation(held) || records[1].SameAssociation(held) {
		t.Errorf("records = %+v, %+v; want the old CA's, then the new CA's", *records[0], *records[1])
	}
}

// RemoveMatching removes the selected records of one host and port, returns
// the others of that host and port, and signs the zone only after a removal.
func TestRemoveMatching(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	zone := &entities.Zone{Name: "example.com."}
	svc.zones[zone.Name] = zone
	zone.SetTLSARecords([]*entities.TLSARecord{
		{Name: "_443._tcp.host", Usage: 3, Data: "aa"},
		{Name: "_443._tcp.Host.example.com.", Usage: 3, Data: "bb"},
		{Name: "_8443._tcp.host.example.com.", Usage: 3, Data: "aa"},
		{Name: "_443._tcp.other.example.com.", Usage: 3, Data: "aa"},
	})
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())
	remove := func() ([]*entities.TLSARecord, error) {
		return publisher.RemoveMatching(ctx, "host.example.com", 443, zone.Name,
			func(r *entities.TLSARecord) bool { return r.Data == "aa" })
	}
	// The second call finds nothing to remove.
	for range 2 {
		kept, err := remove()
		if err != nil {
			t.Fatalf("RemoveMatching: %v", err)
		}
		if len(kept) != 1 || kept[0].Data != "bb" {
			t.Fatalf("kept = %+v, want the record bb", kept)
		}
		if left := zone.RecordSet.TLSARecords; len(left) != 3 || svc.saveSignCalls != 1 {
			t.Fatalf("records left = %d, signatures = %d; want 3 and 1", len(left), svc.saveSignCalls)
		}
	}

	zone.AddTLSARecord(&entities.TLSARecord{Name: "_443._tcp.host.example.com.", Usage: 3, Data: "aa"})
	svc.saveSignErr = errors.New("signing failed")
	if kept, err := remove(); !errors.Is(err, svc.saveSignErr) || kept != nil {
		t.Errorf("RemoveMatching = %v, %v; want the signing error", kept, err)
	}
	svc.zoneErr = errors.New("zone unavailable")
	if kept, err := remove(); !errors.Is(err, svc.zoneErr) || kept != nil {
		t.Errorf("RemoveMatching = %v, %v; want the zone error", kept, err)
	}
}

// Only a DANE-EE record with the SHA-256 of the key can be compared with a
// certificate's pin.
func TestTLSAMatchesSPKI(t *testing.T) {
	for name, tc := range map[string]struct {
		record entities.TLSARecord
		spki   string
		want   bool
	}{
		"same key":             {entities.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1, Data: "AABB"}, "aabb", true},
		"other key":            {entities.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1, Data: "aabb"}, "aacc", false},
		"no pin":               {entities.TLSARecord{Usage: 3, Selector: 1, MatchingType: 1}, "", false},
		"trust anchor":         {entities.TLSARecord{Usage: 2, Selector: 1, MatchingType: 1, Data: "aabb"}, "aabb", false},
		"whole certificate":    {entities.TLSARecord{Usage: 3, Selector: 0, MatchingType: 1, Data: "aabb"}, "aabb", false},
		"SHA-512 of the key":   {entities.TLSARecord{Usage: 3, Selector: 1, MatchingType: 2, Data: "aabb"}, "aabb", false},
		"key without a digest": {entities.TLSARecord{Usage: 3, Selector: 1, MatchingType: 0, Data: "aabb"}, "aabb", false},
	} {
		if got := TLSAMatchesSPKI(&tc.record, tc.spki); got != tc.want {
			t.Errorf("%s: match = %t, want %t", name, got, tc.want)
		}
		if got := TLSAIsTrustAnchor(&tc.record); got != (tc.record.Usage == 2) {
			t.Errorf("%s: trust anchor = %t", name, got)
		}
	}
}

// Records are removed whichever way the zone spells their owner name.
func TestRemoveForHostname_AnySpelling(t *testing.T) {
	ctx := context.Background()
	svc := newTestDNSService()
	svc.zones["example.com."] = &entities.Zone{Name: "example.com."}
	svc.zones["example.com."].SetTLSARecords([]*entities.TLSARecord{
		{Name: "_443._tcp.host", Usage: 2, Data: "aa"},
		{Name: "_443._TCP.Host.example.com.", Usage: 3, Data: "bb"},
		{Name: "_443._tcp.other.example.com.", Usage: 2, Data: "aa"},
	})
	publisher := NewDANEPublisher(svc, testDANEConfig(false), daneTestLogger())

	if err := publisher.RemoveForHostname(ctx, "host.example.com", 443, "example.com."); err != nil {
		t.Fatalf("RemoveForHostname: %v", err)
	}
	left := svc.zones["example.com."].RecordSet.TLSARecords
	if len(left) != 1 || left[0].Name != "_443._tcp.other.example.com." {
		t.Fatalf("expected only the other host's record, got %d records", len(left))
	}
}
