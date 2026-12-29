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

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/wireversion"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestAbsentService_CarriesTheReason asks each service without a backend and
// wants Unavailable with the typed reason and the name of the service.
func TestAbsentService_CarriesTheReason(t *testing.T) {
	ctx := context.Background()
	tests := map[string]func() error{
		"barrier": func() error {
			_, err := (&BarrierGRPCService{}).GetStatus(ctx, &platformv1.BarrierStatusRequest{})
			return err
		},
		"overlay": func() error {
			_, err := (&OverlayService{}).ListVTEPs(ctx, &platformv1.ListVTEPsRequest{})
			return err
		},
		"ntp":            (&NTPGRPCService{}).requireBackend,
		"eab":            (&EABGRPCService{}).requireService,
		"configdelivery": (&ConfigDeliveryGRPCService{}).requireService,
		"ceremony":       func() error { return ceremonyErrorToGRPC(ErrCeremonyNotConfigured) },
		"fido2":          func() error { return fido2ErrorToGRPC(ErrFIDO2NotConfigured) },
		"luks":           func() error { return luksErrorToGRPC(ErrLUKSNotConfigured) },
		"piv":            func() error { return pivErrorToGRPC(ErrPIVNotConfigured) },
		"cluster":        func() error { return ErrClusterNotConfigured{} },
		"idevid":         func() error { return ErrIDevIDServiceNotConfigured{} },
		"registry":       func() error { return ErrRegistryNotConfigured{} },
	}
	for service, ask := range tests {
		t.Run(service, func(t *testing.T) {
			err := ask()
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("code = %s, want Unavailable: %v", status.Code(err), err)
			}
			if got, absent := notConfiguredService(err); !absent || got != service {
				t.Errorf("not configured = %t for %q, want the reason for %q", absent, got, service)
			}
		})
	}
}

// TestRESTErrorBody_NamesOnlyAnAbsentService wants the reason for a backend
// that is absent, and none for one that is there and fails.
func TestRESTErrorBody_NamesOnlyAnAbsentService(t *testing.T) {
	for service, err := range map[string]error{
		"ceremony": ErrCeremonyNotConfigured,
		"cluster":  ErrClusterNotConfigured{},
		"fido2":    ErrFIDO2NotConfigured,
		"luks":     ErrLUKSNotConfigured,
		"piv":      ErrPIVNotConfigured,
	} {
		body := restErrorBody(err)
		if body["reason"] != "SERVICE_NOT_CONFIGURED" || body["service"] != service || body["error"] != err.Error() {
			t.Errorf("%s: body = %v", service, body)
		}
	}
	for _, err := range []error{
		errors.New("the reader is gone"),
		status.Error(codes.Unavailable, "overlay controller is not running"),
		ErrLUKSHardwareUnavailable,
	} {
		if body := restErrorBody(err); body["reason"] != "" || body["service"] != "" {
			t.Errorf("%v: body = %v, want no reason", err, body)
		}
	}
}

// TestMCPVersion_DecodesAsTheContract decodes the MCP answer as the SDK does,
// with protojson, which refuses a field that is there twice.
func TestMCPVersion_DecodesAsTheContract(t *testing.T) {
	data, err := json.Marshal(mcpVersionResponseMap(&platformv1.GetVersionResponse{
		Version: "1.2.3", BuildTime: "today", GitCommit: "abc", GoVersion: "go1", WireVersion: wireversion.WireVersion,
	}))
	if err != nil {
		t.Fatal(err)
	}
	var got platformv1.GetVersionResponse
	if err := protojson.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.GetWireVersion() != wireversion.WireVersion || got.GetBuildTime() != "today" ||
		got.GetGitCommit() != "abc" || got.GetGoVersion() != "go1" {
		t.Errorf("decoded %v", &got)
	}
}

// TestQUICVersion_DecodesAsTheContract decodes the QUIC answer as the SDK does,
// with the payload codec into the generated message.
func TestQUICVersion_DecodesAsTheContract(t *testing.T) {
	payload, err := quicwire.EncodePayload(&QUICDaemonVersionResponse{
		Version: "1.2.3", BuildTime: "today", GitCommit: "abc", GoVersion: "go1", WireVersion: wireversion.WireVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got platformv1.GetVersionResponse
	if err := quicwire.DecodePayload(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.GetWireVersion() != wireversion.WireVersion || got.GetVersion() != "1.2.3" || got.GetBuildTime() != "today" {
		t.Errorf("decoded %v", &got)
	}
}

// TestRESTVersion_StatesTheContractNumber decodes the REST answer as the SDK
// does, with protojson.
func TestRESTVersion_StatesTheContractNumber(t *testing.T) {
	recorder := httptest.NewRecorder()
	(&RESTServer{logger: slog.New(slog.DiscardHandler)}).handleVersion(recorder,
		httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))
	var got platformv1.GetVersionResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(recorder.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.GetWireVersion() != wireversion.WireVersion {
		t.Errorf("wire_version = %d in %s", got.GetWireVersion(), recorder.Body)
	}
}
