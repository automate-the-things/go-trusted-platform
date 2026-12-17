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
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const getServiceStatusMethod = platformv1.PlatformDaemon_GetServiceStatus_FullMethodName

// TestDaemonGetServiceSendsName proves GetServiceStatus reaches the daemon's
// OpDaemonGetService handler as {name: <service>}, the field the handler
// reads, not the ServiceType enum (#3381).
func TestDaemonGetServiceSendsName(t *testing.T) {
	encode, ok := methodRequestEncoders[getServiceStatusMethod]
	if !ok {
		t.Fatal("no request encoder registered for GetServiceStatus")
	}
	wire, err := encode(&platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_DNS})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	payload, err := quicwire.EncodePayload(wire)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	// Decode as the daemon's QUICDaemonServiceRequest does.
	var got struct {
		Name string `codec:"name"`
	}
	if err := quicwire.DecodePayload(payload, &got); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if got.Name != "dns" {
		t.Fatalf("name = %q, want dns", got.Name)
	}
}

// TestDaemonGetServiceInvokeOverWire proves a GetServiceStatus call travels
// as OpDaemonGetService carrying the service's name and the daemon's bare
// record comes back as the reply's Service.
func TestDaemonGetServiceInvokeOverWire(t *testing.T) {
	record, err := quicwire.EncodePayload(&daemonServiceInfoWire{Name: "tpm", Status: "stopped"})
	if err != nil {
		t.Fatalf("encode reply: %v", err)
	}
	sender := &recordingSender{respPayload: record}
	conn := newConnWithSender(t, sender)

	got := &platformv1.GetServiceStatusResponse{}
	req := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_TPM}
	if err := conn.Invoke(context.Background(), getServiceStatusMethod, req, got); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if sender.rawOpcode != quicwire.OpDaemonGetService {
		t.Fatalf("opcode = 0x%02X, want OpDaemonGetService", sender.rawOpcode)
	}
	var sent struct {
		Name string `codec:"name"`
	}
	if err := quicwire.DecodePayload(sender.rawPayload, &sent); err != nil {
		t.Fatalf("decode sent request: %v", err)
	}
	if sent.Name != "tpm" {
		t.Fatalf("sent name = %q, want tpm", sent.Name)
	}
	if got.GetService().GetName() != "tpm" ||
		got.GetService().GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_STOPPED {
		t.Fatalf("reply service = %v", got.GetService())
	}
}

func TestDaemonGetServiceRefusesUnknownType(t *testing.T) {
	for _, svc := range []platformv1.ServiceType{
		platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED,
		platformv1.ServiceType(999),
	} {
		_, err := encodeDaemonGetServiceRequest(&platformv1.GetServiceStatusRequest{Service: svc})
		var unknown errUnknownDaemonService
		if !errors.As(err, &unknown) {
			t.Fatalf("%v: err = %v, want errUnknownDaemonService", svc, err)
		}
		if !strings.Contains(err.Error(), svc.String()) {
			t.Errorf("%v: error %q does not name the service", svc, err)
		}
	}
	if _, err := encodeDaemonGetServiceRequest(&platformv1.ListServicesRequest{}); err == nil {
		t.Error("wrong args type accepted")
	}
}

// TestDaemonGetServiceInvokeRefusesUnspecified proves an SDK caller sees an
// unknown ServiceType as a gRPC InvalidArgument status naming the type, the
// only form the adapter hands back, and that nothing is sent.
func TestDaemonGetServiceInvokeRefusesUnspecified(t *testing.T) {
	sender := &recordingSender{}
	conn := newConnWithSender(t, sender)
	req := &platformv1.GetServiceStatusRequest{Service: platformv1.ServiceType_SERVICE_TYPE_UNSPECIFIED}
	err := conn.Invoke(context.Background(), getServiceStatusMethod, req, &platformv1.GetServiceStatusResponse{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Invoke code = %v (%v), want InvalidArgument", status.Code(err), err)
	}
	if msg := status.Convert(err).Message(); !strings.Contains(msg, "SERVICE_TYPE_UNSPECIFIED") {
		t.Errorf("message %q does not name the service type", msg)
	}
	if sender.rawCalls != 0 || sender.encCalls != 0 {
		t.Errorf("request sent: %d raw, %d encoded", sender.rawCalls, sender.encCalls)
	}
}

// TestDaemonGetServiceWrapsRecord proves the bare QUICDaemonServiceInfo the
// daemon answers comes back as GetServiceStatusResponse.Service.
func TestDaemonGetServiceWrapsRecord(t *testing.T) {
	decode, ok := methodResponseDecoders[getServiceStatusMethod]
	if !ok {
		t.Fatal("no response decoder registered for GetServiceStatus")
	}
	started := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	payload, err := quicwire.EncodePayload(&daemonServiceInfoWire{
		Name:       "dns",
		Status:     "running",
		StartedAt:  started.Unix(),
		Uptime:     "1h2m3s",
		StartCount: 2,
		StopCount:  1,
		LastError:  "boom",
	})
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	var reply platformv1.GetServiceStatusResponse
	if err := decode(payload, &reply); err != nil {
		t.Fatalf("decode: %v", err)
	}
	svc := reply.GetService()
	if svc == nil {
		t.Fatal("reply has no service")
	}
	if svc.GetName() != "dns" || svc.GetType() != platformv1.ServiceType_SERVICE_TYPE_DNS {
		t.Errorf("name/type = %q/%v", svc.GetName(), svc.GetType())
	}
	if svc.GetStatus() != platformv1.ServiceStatus_SERVICE_STATUS_RUNNING ||
		svc.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
		t.Errorf("status/health = %v/%v", svc.GetStatus(), svc.GetHealth())
	}
	if !svc.GetStartedAt().AsTime().Equal(started) {
		t.Errorf("startedAt = %v, want %v", svc.GetStartedAt().AsTime(), started)
	}
	if svc.GetUptimeSeconds() != 3723 {
		t.Errorf("uptime = %d, want 3723", svc.GetUptimeSeconds())
	}
	md := svc.GetMetadata()
	if md["start_count"] != "2" || md["stop_count"] != "1" || md["last_error"] != "boom" {
		t.Errorf("metadata = %v", md)
	}
}

func TestDaemonGetServiceDecodeErrors(t *testing.T) {
	payload, err := quicwire.EncodePayload(&daemonServiceInfoWire{Name: "dns", Uptime: "soon"})
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	var reply platformv1.GetServiceStatusResponse
	var bad ErrDecodingFailed
	if err := decodeDaemonGetServiceReply(payload, &reply); !errors.As(err, &bad) {
		t.Errorf("bad uptime: err = %v, want ErrDecodingFailed", err)
	}
	if err := decodeDaemonGetServiceReply(payload, &platformv1.ListServicesResponse{}); err == nil {
		t.Error("wrong reply type accepted")
	}
}
