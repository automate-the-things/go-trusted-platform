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

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// handleVTPMExportBundle Tests
// =============================================================================

func TestVTPMExportBundle_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}

	exportReq := VTPMExportBundleRequest{ID: "test-001"}
	payload, err := quicwire.EncodePayload(&exportReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var exportResp VTPMExportBundleResponse
	if err := quicwire.DecodePayload(resp.Payload, &exportResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if exportResp.ID != "test-001" {
		t.Errorf("expected bundle ID test-001, got %s", exportResp.ID)
	}
	if len(exportResp.Data) == 0 {
		t.Error("expected exported data to be non-empty")
	}
	if exportResp.Size == 0 {
		t.Error("expected size to be non-zero")
	}
}

func TestVTPMExportBundle_NotFound(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	exportReq := VTPMExportBundleRequest{ID: "nonexistent"}
	payload, err := quicwire.EncodePayload(&exportReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusNotFound {
		t.Errorf("expected status NotFound, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMExportBundle_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	exportReq := VTPMExportBundleRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&exportReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMExportBundle_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExportBundle,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// handleVTPMImportBundle Tests
// =============================================================================

func TestVTPMImportBundle_Success(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	importReq := VTPMImportBundleRequest{Data: []byte("mock-bundle-data")}
	payload, err := quicwire.EncodePayload(&importReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMImportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var importResp VTPMImportBundleResponse
	if err := quicwire.DecodePayload(resp.Payload, &importResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if importResp.BundleID == "" {
		t.Error("expected bundle ID to be non-empty")
	}
}

func TestVTPMImportBundle_MissingData(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	importReq := VTPMImportBundleRequest{Data: nil}
	payload, err := quicwire.EncodePayload(&importReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMImportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMImportBundle_EmptyData(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	importReq := VTPMImportBundleRequest{Data: []byte{}}
	payload, err := quicwire.EncodePayload(&importReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMImportBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMImportBundle_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMImportBundle,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}
