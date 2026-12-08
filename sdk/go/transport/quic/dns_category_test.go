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

package quic

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestDNSUpdateZone_FramesUnderTheDNSCategory proves the UpdateZone client
// call travels as OpDNSCategory (0x61) with sub-opcode 0x30 in payload[0]
// and the UpdateZoneRequest in payload[1:], and decodes the reply.
func TestDNSUpdateZone_FramesUnderTheDNSCategory(t *testing.T) {
	want := &platformv1.UpdateZoneResponse{
		Zone: &platformv1.Zone{Name: "example.com.", Ttl: 7200, Description: "updated"},
	}
	encoded, err := quicwire.EncodePayload(want)
	if err != nil {
		t.Fatalf("encode reply: %v", err)
	}
	sender := &recordingSender{respPayload: encoded}
	conn := newConnWithSender(t, sender)

	req := &platformv1.UpdateZoneRequest{Name: "example.com.", Ttl: 7200, Description: "updated"}
	got := &platformv1.UpdateZoneResponse{}
	if err := conn.Invoke(context.Background(), platformv1.DNSService_UpdateZone_FullMethodName, req, got); err != nil {
		t.Fatalf("Invoke() unexpected error: %v", err)
	}

	if sender.rawOpcode != quicwire.OpDNSCategory {
		t.Fatalf("opcode = 0x%02X, want OpDNSCategory 0x%02X", sender.rawOpcode, quicwire.OpDNSCategory)
	}
	if len(sender.rawPayload) == 0 || sender.rawPayload[0] != quicwire.OpDNSUpdateZone {
		t.Fatalf("payload[0] = %v, want sub-opcode 0x%02X", sender.rawPayload, quicwire.OpDNSUpdateZone)
	}
	var sent platformv1.UpdateZoneRequest
	if err := quicwire.DecodePayload(sender.rawPayload[1:], &sent); err != nil {
		t.Fatalf("decode sent request: %v", err)
	}
	if !proto.Equal(&sent, req) {
		t.Fatalf("sent request = %v, want %v", &sent, req)
	}
	if !proto.Equal(got.GetZone(), want.GetZone()) {
		t.Fatalf("decoded zone = %v, want %v", got.GetZone(), want.GetZone())
	}
}

// TestDNSUpdateZone_NotFoundMapsToGRPCNotFound proves a daemon NotFound
// reply (unknown zone) surfaces as codes.NotFound, as gRPC UpdateZone does.
func TestDNSUpdateZone_NotFoundMapsToGRPCNotFound(t *testing.T) {
	sender := &recordingSender{
		sendRequestErr: &quicwire.ErrProtocol{Status: quicwire.StatusNotFound, Message: "zone not found"},
	}
	conn := newConnWithSender(t, sender)

	err := conn.Invoke(context.Background(), platformv1.DNSService_UpdateZone_FullMethodName,
		&platformv1.UpdateZoneRequest{Name: "missing.com."}, &platformv1.UpdateZoneResponse{})

	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("expected gRPC status error, got %T: %v", err, err)
	}
	if st.Code() != codes.NotFound {
		t.Fatalf("code = %v, want %v", st.Code(), codes.NotFound)
	}
}

// TestDNSService_EveryMethodHasAQUICRoute: each of the DNSService methods
// resolves to an opcode, and a category opcode to a sub-opcode, so no CLI
// verb is refused by the SDK before it reaches the daemon.
func TestDNSService_EveryMethodHasAQUICRoute(t *testing.T) {
	methods := platformv1.DNSService_ServiceDesc.Methods
	if len(methods) != 13 {
		t.Fatalf("DNSService has %d methods, this test expects 13", len(methods))
	}
	for _, m := range methods {
		full := "/platform.v1.DNSService/" + m.MethodName
		op, ok := grpcMethodToOpcodeMap[full]
		if !ok {
			t.Errorf("%s has no QUIC opcode", full)
			continue
		}
		if _, isCat := categoryOpcodes[op]; isCat {
			if _, ok := categorySubOpcodeMap[full]; !ok {
				t.Errorf("%s routes to category 0x%02X with no sub-opcode", full, op)
			}
		}
	}
}

// TestDNSCategoryRPCs_FrameUnderTheDNSCategory: the five RPCs with no flat
// message travel as OpDNSCategory with their sub-opcode and the platform.v1
// request, and the reply decodes into the pb response.
func TestDNSCategoryRPCs_FrameUnderTheDNSCategory(t *testing.T) {
	zone := &platformv1.Zone{Name: "example.com.", Ttl: 3600}
	cases := []struct {
		method string
		sub    byte
		req    proto.Message
		reply  proto.Message
		got    proto.Message
		sent   proto.Message
	}{
		{platformv1.DNSService_GetZone_FullMethodName, quicwire.OpDNSGetZoneRPC,
			&platformv1.GetZoneRequest{Name: "example.com."},
			&platformv1.GetZoneResponse{Zone: zone}, &platformv1.GetZoneResponse{}, &platformv1.GetZoneRequest{}},
		{platformv1.DNSService_UpdateRecord_FullMethodName, quicwire.OpDNSUpdateRecordRPC,
			&platformv1.UpdateRecordRequest{ZoneName: "example.com."},
			&platformv1.UpdateRecordResponse{Zone: zone}, &platformv1.UpdateRecordResponse{}, &platformv1.UpdateRecordRequest{}},
		{platformv1.DNSService_SignZone_FullMethodName, quicwire.OpDNSSignZone,
			&platformv1.SignZoneRequest{ZoneName: "example.com."},
			&platformv1.SignZoneResponse{Zone: zone}, &platformv1.SignZoneResponse{}, &platformv1.SignZoneRequest{}},
		{platformv1.DNSService_GetDNSSECStatus_FullMethodName, quicwire.OpDNSGetDNSSECStatus,
			&platformv1.GetDNSSECStatusRequest{ZoneName: "example.com."},
			&platformv1.GetDNSSECStatusResponse{Status: &platformv1.DNSSECStatus{Enabled: true}}, &platformv1.GetDNSSECStatusResponse{}, &platformv1.GetDNSSECStatusRequest{}},
		{platformv1.DNSService_Register_FullMethodName, quicwire.OpDNSRegister,
			&platformv1.RegisterRequest{Fqdn: "host.example.com.", Ip: "192.0.2.10"},
			&platformv1.RegisterResponse{Zone: zone}, &platformv1.RegisterResponse{}, &platformv1.RegisterRequest{}},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			encoded, err := quicwire.EncodePayload(tc.reply)
			if err != nil {
				t.Fatalf("encode reply: %v", err)
			}
			sender := &recordingSender{respPayload: encoded}
			conn := newConnWithSender(t, sender)

			if err := conn.Invoke(context.Background(), tc.method, tc.req, tc.got); err != nil {
				t.Fatalf("Invoke() unexpected error: %v", err)
			}
			if sender.rawOpcode != quicwire.OpDNSCategory {
				t.Fatalf("opcode = 0x%02X, want OpDNSCategory 0x%02X", sender.rawOpcode, quicwire.OpDNSCategory)
			}
			if len(sender.rawPayload) == 0 || sender.rawPayload[0] != tc.sub {
				t.Fatalf("payload[0] = %v, want sub-opcode 0x%02X", sender.rawPayload, tc.sub)
			}
			if err := quicwire.DecodePayload(sender.rawPayload[1:], tc.sent); err != nil {
				t.Fatalf("decode sent request: %v", err)
			}
			if !proto.Equal(tc.sent, tc.req) {
				t.Fatalf("sent request = %v, want %v", tc.sent, tc.req)
			}
			if !proto.Equal(tc.got, tc.reply) {
				t.Fatalf("decoded reply = %v, want %v", tc.got, tc.reply)
			}
		})
	}
}
