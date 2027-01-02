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
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_Service_GetRecord_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords: []*entities.ARecord{
				{Name: "www.example.com", Value: "1.2.3.4", TTL: 3600},
			},
		},
	}
	mockDAO.AddZone(zone)

	rec, err := svc.GetRecord(ctx, "www.example.com", "A")
	require.NoError(t, err)
	assert.Equal(t, "www.example.com", rec.(*entities.ARecord).Name)
}

func TestCoverage_Service_GetRecord_NotFound(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords: []*entities.ARecord{},
		},
	}
	mockDAO.AddZone(zone)

	_, err := svc.GetRecord(ctx, "www.example.com", "A")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "record not found")
}

func TestCoverage_Service_GetRecord_UnsupportedType(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	_, err := svc.GetRecord(ctx, "www.example.com", "UNSUPPORTED")
	assert.ErrorIs(t, err, ErrRecordTypeNotSupported)
}

func TestCoverage_Service_GetRecord_AllTypes(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			AAAARecords:  []*entities.AAAARecord{{Name: "ipv6.example.com", Value: "::1", TTL: 3600}},
			CNAMERecords: []*entities.CNAMERecord{{Name: "alias.example.com", Value: "example.com.", TTL: 3600}},
			TXTRecords:   []*entities.TXTRecord{{Name: "txt.example.com", Value: "v=spf1", TTL: 3600}},
			MXRecords:    []*entities.MXRecord{{Name: "mx.example.com", Value: "mail.example.com.", Priority: 10, TTL: 3600}},
			NSRecords:    []*entities.NSRecord{{Name: "ns.example.com", Value: "ns1.example.com.", TTL: 3600}},
		},
	}
	mockDAO.AddZone(zone)

	tests := []struct {
		name       string
		recordName string
		recordType string
	}{
		{"AAAA", "ipv6.example.com", "AAAA"},
		{"CNAME", "alias.example.com", "CNAME"},
		{"TXT", "txt.example.com", "TXT"},
		{"MX", "mx.example.com", "MX"},
		{"NS", "ns.example.com", "NS"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec, err := svc.GetRecord(ctx, tt.recordName, tt.recordType)
			require.NoError(t, err)
			assert.NotNil(t, rec)
		})
	}
}

func TestCoverage_Service_ListRecords_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords:     []*entities.ARecord{{Name: "www", Value: "1.2.3.4", TTL: 3600}},
			AAAARecords:  []*entities.AAAARecord{{Name: "ipv6", Value: "::1", TTL: 3600}},
			CNAMERecords: []*entities.CNAMERecord{{Name: "alias", Value: "example.com.", TTL: 3600}},
			TXTRecords:   []*entities.TXTRecord{{Name: "txt", Value: "v=spf1", TTL: 3600}},
			MXRecords:    []*entities.MXRecord{{Name: "mx", Value: "mail.example.com.", Priority: 10, TTL: 3600}},
			NSRecords:    []*entities.NSRecord{{Name: "ns", Value: "ns1.example.com.", TTL: 3600}},
		},
	}
	mockDAO.AddZone(zone)

	records, err := svc.ListRecords(ctx, zoneName)
	require.NoError(t, err)
	assert.Len(t, records, 6)
}

func TestCoverage_Service_ListRecords_ZoneNotFound(t *testing.T) {
	svc, _ := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	_, err := svc.ListRecords(ctx, "nonexistent.com.")
	assert.Error(t, err)
}

func TestCoverage_Service_Resolve_Success(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords: []*entities.ARecord{
				{Name: "www.example.com", Value: "1.2.3.4", TTL: 3600},
				{Name: "www.example.com", Value: "5.6.7.8", TTL: 3600},
			},
		},
	}
	mockDAO.AddZone(zone)

	results, err := svc.Resolve(ctx, "www.example.com", "A")
	require.NoError(t, err)
	assert.Len(t, results, 2)
}

func TestCoverage_Service_Resolve_NotFound(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords: []*entities.ARecord{},
		},
	}
	mockDAO.AddZone(zone)

	_, err := svc.Resolve(ctx, "missing.example.com", "A")
	assert.ErrorIs(t, err, ErrRecordNotFound)
}

func TestCoverage_Service_Resolve_UnsupportedType(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	_, err := svc.Resolve(ctx, "www.example.com", "UNSUPPORTED")
	assert.ErrorIs(t, err, ErrRecordTypeNotSupported)
}

func TestCoverage_Service_Resolve_AllTypes(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			AAAARecords:  []*entities.AAAARecord{{Name: "ipv6.example.com", Value: "::1", TTL: 3600}},
			CNAMERecords: []*entities.CNAMERecord{{Name: "alias.example.com", Value: "example.com.", TTL: 3600}},
			TXTRecords:   []*entities.TXTRecord{{Name: "txt.example.com", Value: "v=spf1", TTL: 3600}},
			MXRecords:    []*entities.MXRecord{{Name: "mx.example.com", Value: "mail.example.com.", Priority: 10, TTL: 3600}},
			NSRecords:    []*entities.NSRecord{{Name: "ns.example.com", Value: "ns1.example.com.", TTL: 3600}},
		},
	}
	mockDAO.AddZone(zone)

	tests := []struct {
		name       string
		recordName string
		recordType string
		expected   string
	}{
		{"AAAA", "ipv6.example.com", "AAAA", "::1"},
		{"CNAME", "alias.example.com", "CNAME", "example.com."},
		{"TXT", "txt.example.com", "TXT", "v=spf1"},
		{"MX", "mx.example.com", "MX", "mail.example.com."},
		{"NS", "ns.example.com", "NS", "ns1.example.com."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := svc.Resolve(ctx, tt.recordName, tt.recordType)
			require.NoError(t, err)
			assert.Contains(t, results, tt.expected)
		})
	}
}

func TestCoverage_Service_AddRecord_AllTypes(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	types := []struct {
		recordType string
		name       string
		value      string
	}{
		{"A", "www.example.com", "1.2.3.4"},
		{"AAAA", "ipv6.example.com", "::1"},
		{"CNAME", "alias.example.com", "example.com."},
		{"TXT", "txt.example.com", "v=spf1"},
		{"MX", "mx.example.com", "mail.example.com."},
		{"NS", "ns.example.com", "ns1.example.com."},
	}

	for _, tt := range types {
		t.Run(tt.recordType, func(t *testing.T) {
			err := svc.AddRecord(ctx, tt.name, tt.recordType, tt.value, 3600)
			require.NoError(t, err)
		})
	}
}

func TestCoverage_Service_AddRecord_UnsupportedType(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	err := svc.AddRecord(ctx, "www.example.com", "PTR", "target.example.com.", 3600)
	assert.ErrorIs(t, err, ErrRecordTypeNotSupported)
}

func TestCoverage_Service_DeleteRecord_AllTypes(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
		RecordSet: entities.RecordSet{
			ARecords:     []*entities.ARecord{{Name: "www.example.com", Value: "1.2.3.4", TTL: 3600}},
			AAAARecords:  []*entities.AAAARecord{{Name: "ipv6.example.com", Value: "::1", TTL: 3600}},
			CNAMERecords: []*entities.CNAMERecord{{Name: "alias.example.com", Value: "example.com.", TTL: 3600}},
			TXTRecords:   []*entities.TXTRecord{{Name: "txt.example.com", Value: "v=spf1", TTL: 3600}},
			MXRecords:    []*entities.MXRecord{{Name: "mx.example.com", Value: "mail.example.com.", Priority: 10, TTL: 3600}},
			NSRecords:    []*entities.NSRecord{{Name: "ns.example.com", Value: "ns1.example.com.", TTL: 3600}},
		},
	}
	mockDAO.AddZone(zone)

	types := []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS"}
	names := []string{"www.example.com", "ipv6.example.com", "alias.example.com", "txt.example.com", "mx.example.com", "ns.example.com"}

	for i, rt := range types {
		t.Run(rt, func(t *testing.T) {
			err := svc.DeleteRecord(ctx, names[i], rt)
			require.NoError(t, err)
		})
	}
}

func TestCoverage_Service_DeleteRecord_UnsupportedType(t *testing.T) {
	svc, mockDAO := createServiceWithMockDAO(t, "tenant-1")
	ctx := context.Background()

	zoneName := "example.com."
	zone := &entities.Zone{
		ID:       util.NewID([]byte(zoneName)),
		Name:     zoneName,
		TenantID: "tenant-1",
		TTL:      3600,
	}
	mockDAO.AddZone(zone)

	err := svc.DeleteRecord(ctx, "www.example.com", "PTR")
	assert.ErrorIs(t, err, ErrRecordTypeNotSupported)
}

// An operator add or delete of an address record or CNAME clears the pending
// template entries of that owner, so a restart never restores a record the
// operator took over (Codex round 5 P1 on #2573).
func TestRecordMutation_ClearsPendingAddressRecords(t *testing.T) {
	ctx := context.Background()
	pendingAfter := func(t *testing.T, svc *Service) []string {
		t.Helper()
		z, err := svc.zoneDAO.GetByName(ctx, "example.com.")
		require.NoError(t, err)
		require.NotNil(t, z)
		return z.PendingAddressRecords
	}

	for _, tc := range []struct {
		recordType, value, other string
	}{
		{"A", "192.0.2.1", "AAAA/www"},
		{"AAAA", "2001:db8::1", "A/www"},
	} {
		t.Run(tc.recordType+"/add", func(t *testing.T) {
			svc, zone := newRecordAPIService(t)
			zone.PendingAddressRecords = []string{"A/www", "AAAA/www", "A/mail"}
			require.NoError(t, svc.AddRecord(ctx, "www.example.com.", tc.recordType, tc.value, 0))
			assert.ElementsMatch(t, []string{tc.other, "A/mail"}, pendingAfter(t, svc))
		})
		t.Run(tc.recordType+"/add-delete", func(t *testing.T) {
			svc, zone := newRecordAPIService(t)
			zone.PendingAddressRecords = []string{"A/www", "AAAA/www", "A/mail"}
			require.NoError(t, svc.AddRecord(ctx, "www.example.com.", tc.recordType, tc.value, 0))
			require.NoError(t, svc.DeleteRecord(ctx, "www.example.com.", tc.recordType))
			assert.ElementsMatch(t, []string{tc.other, "A/mail"}, pendingAfter(t, svc))
		})
	}

	t.Run("canonical owner match", func(t *testing.T) {
		svc, zone := newRecordAPIService(t)
		zone.PendingAddressRecords = []string{"A/WWW", "A/mail"}
		require.NoError(t, svc.AddRecord(ctx, "www.example.com.", "A", "192.0.2.1", 0))
		assert.Equal(t, []string{"A/mail"}, pendingAfter(t, svc))
	})

	t.Run("CNAME clears both families", func(t *testing.T) {
		svc, zone := newRecordAPIService(t)
		zone.PendingAddressRecords = []string{"A/www", "AAAA/www", "A/mail"}
		require.NoError(t, svc.AddRecord(ctx, "www.example.com.", "CNAME", "target.example.net.", 0))
		assert.Equal(t, []string{"A/mail"}, pendingAfter(t, svc))
	})

	t.Run("other types leave pending", func(t *testing.T) {
		svc, zone := newRecordAPIService(t)
		zone.PendingAddressRecords = []string{"A/www", "AAAA/www"}
		require.NoError(t, svc.AddRecord(ctx, "www.example.com.", "TXT", "v=spf1", 0))
		assert.Equal(t, []string{"A/www", "AAAA/www"}, pendingAfter(t, svc))
	})

	t.Run("last entry leaves nil", func(t *testing.T) {
		svc, zone := newRecordAPIService(t)
		zone.PendingAddressRecords = []string{"A/www"}
		require.NoError(t, svc.AddRecord(ctx, "www.example.com.", "A", "192.0.2.1", 0))
		assert.Nil(t, pendingAfter(t, svc))
	})
}
