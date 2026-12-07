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

//go:build codec_msgpack

package daemon

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dnsCategoryRPCSubOpcodes lists the sub-opcodes that carry the gRPC
// DNSService methods with no flat-wire message, with a valid request each.
var dnsCategoryRPCSubOpcodes = []struct {
	name string
	sub  byte
	req  interface{}
}{
	{"GetZone", quicwire.OpDNSGetZoneRPC, &platformv1.GetZoneRequest{Name: "example.com."}},
	{"UpdateRecord", quicwire.OpDNSUpdateRecordRPC, &platformv1.UpdateRecordRequest{
		ZoneName:  "example.com.",
		OldRecord: &platformv1.Record{Type: platformv1.RecordType_RECORD_TYPE_A, Record: &platformv1.Record_A{A: &platformv1.ARecord{Name: "test", Value: "192.168.1.1", Ttl: 3600}}},
		NewRecord: &platformv1.Record{Type: platformv1.RecordType_RECORD_TYPE_A, Record: &platformv1.Record_A{A: &platformv1.ARecord{Name: "test", Value: "192.168.1.2", Ttl: 7200}}},
	}},
	{"SignZone", quicwire.OpDNSSignZone, &platformv1.SignZoneRequest{ZoneName: "example.com."}},
	{"GetDNSSECStatus", quicwire.OpDNSGetDNSSECStatus, &platformv1.GetDNSSECStatusRequest{ZoneName: "example.com."}},
	{"Register", quicwire.OpDNSRegister, &platformv1.RegisterRequest{Fqdn: "host.example.com.", Ip: "192.0.2.10"}},
}

func TestDNSCategory_GetZone(t *testing.T) {
	ctx := context.Background()

	t.Run("success returns the zone", func(t *testing.T) {
		handler := createDNSUnitTestHandler(NewMockDNSService())
		req := dnsCategoryRequest(t, quicwire.OpDNSGetZoneRPC, &platformv1.GetZoneRequest{Name: "example.com."})

		resp := handler.HandleRequest(ctx, req)

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var result platformv1.GetZoneResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &result))
		assert.Equal(t, "example.com.", result.GetZone().GetName())
	})

	t.Run("unknown zone is not found", func(t *testing.T) {
		mock := NewMockDNSService()
		mock.ZoneFunc = func(ctx context.Context, zoneName string) (*entities.Zone, error) {
			return nil, dns.ErrZoneNotFound
		}
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSGetZoneRPC, &platformv1.GetZoneRequest{Name: "missing.com."})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusNotFound, resp.Status)
	})

	t.Run("missing name is invalid argument", func(t *testing.T) {
		mock := NewMockDNSService()
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSGetZoneRPC, &platformv1.GetZoneRequest{})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
		assert.Zero(t, mock.CallCount("Zone"))
	})
}

func TestDNSCategory_UpdateRecord(t *testing.T) {
	ctx := context.Background()

	t.Run("success replaces the record", func(t *testing.T) {
		mock := NewMockDNSService()
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSUpdateRecordRPC, dnsCategoryRPCSubOpcodes[1].req)

		resp := handler.HandleRequest(ctx, req)

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var result platformv1.UpdateRecordResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &result))
		assert.True(t, result.GetStatus().GetSuccess())
		require.NotNil(t, mock.SavedZone)
		require.Len(t, mock.SavedZone.RecordSet.ARecords, 1)
		assert.Equal(t, "192.168.1.2", mock.SavedZone.RecordSet.ARecords[0].Value)
	})

	t.Run("missing records is invalid argument", func(t *testing.T) {
		mock := NewMockDNSService()
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSUpdateRecordRPC, &platformv1.UpdateRecordRequest{ZoneName: "example.com."})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
		assert.Zero(t, mock.CallCount("Save"))
	})
}

func TestDNSCategory_SignZone(t *testing.T) {
	ctx := context.Background()

	t.Run("success signs and saves", func(t *testing.T) {
		mock := NewMockDNSService()
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSSignZone, &platformv1.SignZoneRequest{ZoneName: "example.com."})

		resp := handler.HandleRequest(ctx, req)

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var result platformv1.SignZoneResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &result))
		assert.True(t, result.GetStatus().GetSuccess())
		assert.Equal(t, 1, mock.CallCount("SignZone"))
		assert.Equal(t, 1, mock.CallCount("Save"))
	})

	t.Run("signing failure is internal error", func(t *testing.T) {
		mock := NewMockDNSService()
		mock.SignZoneFunc = func(zone *entities.Zone) error { return errDNSCategoryTestSave }
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSSignZone, &platformv1.SignZoneRequest{ZoneName: "example.com."})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusInternalError, resp.Status)
		assert.Zero(t, mock.CallCount("Save"))
	})
}

func TestDNSCategory_GetDNSSECStatus(t *testing.T) {
	ctx := context.Background()

	t.Run("success reports the zone state", func(t *testing.T) {
		mock := NewMockDNSService()
		mock.DNSSECEnabledValue = true
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSGetDNSSECStatus, &platformv1.GetDNSSECStatusRequest{ZoneName: "example.com."})

		resp := handler.HandleRequest(ctx, req)

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var result platformv1.GetDNSSECStatusResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &result))
		assert.True(t, result.GetStatus().GetEnabled())
		assert.False(t, result.GetStatus().GetZoneSigned())
	})

	t.Run("missing zone name is invalid argument", func(t *testing.T) {
		handler := createDNSUnitTestHandler(NewMockDNSService())
		req := dnsCategoryRequest(t, quicwire.OpDNSGetDNSSECStatus, &platformv1.GetDNSSECStatusRequest{})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
	})
}

func TestDNSCategory_Register(t *testing.T) {
	ctx := context.Background()

	t.Run("success registers the host", func(t *testing.T) {
		mock := NewMockDNSService()
		var gotFQDN, gotIP string
		mock.RegisterFunc = func(ctx context.Context, fqdn, ip string) (*entities.Zone, error) {
			gotFQDN, gotIP = fqdn, ip
			return &entities.Zone{Name: "example.com."}, nil
		}
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSRegister, &platformv1.RegisterRequest{Fqdn: "host.example.com.", Ip: "192.0.2.10"})

		resp := handler.HandleRequest(ctx, req)

		require.Equal(t, quicwire.StatusOK, resp.Status, string(resp.Payload))
		var result platformv1.RegisterResponse
		require.NoError(t, quicwire.DecodePayload(resp.Payload, &result))
		assert.True(t, result.GetStatus().GetSuccess())
		assert.Equal(t, "host.example.com.", gotFQDN)
		assert.Equal(t, "192.0.2.10", gotIP)
	})

	t.Run("existing zone is already exists", func(t *testing.T) {
		mock := NewMockDNSService()
		mock.RegisterFunc = func(ctx context.Context, fqdn, ip string) (*entities.Zone, error) {
			return nil, dns.ErrZoneAlreadyExists
		}
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSRegister, &platformv1.RegisterRequest{Fqdn: "example.com.", Ip: "192.0.2.10"})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusAlreadyExists, resp.Status)
	})

	t.Run("missing ip is invalid argument", func(t *testing.T) {
		mock := NewMockDNSService()
		handler := createDNSUnitTestHandler(mock)
		req := dnsCategoryRequest(t, quicwire.OpDNSRegister, &platformv1.RegisterRequest{Fqdn: "host.example.com."})

		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
		assert.Zero(t, mock.CallCount("Register"))
	})
}

// TestDNSCategory_RPCs_NotConfigured: with no DNS service every new
// sub-opcode answers unavailable, and an undecodable body is refused.
func TestDNSCategory_RPCs_NotConfigured(t *testing.T) {
	ctx := context.Background()
	for _, tc := range dnsCategoryRPCSubOpcodes {
		t.Run(tc.name+" unavailable", func(t *testing.T) {
			handler := newTestQUICServiceHandler(logging.DefaultLogger())
			resp := handler.HandleRequest(ctx, dnsCategoryRequest(t, tc.sub, tc.req))
			assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
		})
		t.Run(tc.name+" undecodable", func(t *testing.T) {
			handler := createDNSUnitTestHandler(NewMockDNSService())
			resp := handler.HandleRequest(ctx, &quicwire.Request{
				Opcode:  quicwire.OpDNSCategory,
				Payload: []byte{tc.sub, 0xC1},
			})
			assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
		})
	}
}
