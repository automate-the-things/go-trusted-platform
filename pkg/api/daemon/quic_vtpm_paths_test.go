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
// handleVTPMGetTPMSocketPath Tests
// =============================================================================

func TestVTPMGetTPMSocketPath_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	ctx := context.Background()

	pathReq := VTPMGetPathRequest{ID: "test-001"}
	payload, err := quicwire.EncodePayload(&pathReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetSocketPath,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var pathResp VTPMGetPathResponse
	if err := quicwire.DecodePayload(resp.Payload, &pathResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if pathResp.Path == "" {
		t.Error("expected non-empty socket path")
	}
	if pathResp.ID != "test-001" {
		t.Errorf("expected ID test-001, got %s", pathResp.ID)
	}
}

func TestVTPMGetTPMSocketPath_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	pathReq := VTPMGetPathRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&pathReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetSocketPath,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMGetTPMSocketPath_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetSocketPath,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// handleVTPMGetNVRAMPath Tests
// =============================================================================

func TestVTPMGetNVRAMPath_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	ctx := context.Background()

	pathReq := VTPMGetPathRequest{ID: "test-001"}
	payload, err := quicwire.EncodePayload(&pathReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetNVRAMPath,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var pathResp VTPMGetPathResponse
	if err := quicwire.DecodePayload(resp.Payload, &pathResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if pathResp.Path == "" {
		t.Error("expected non-empty NVRAM path")
	}
	if pathResp.ID != "test-001" {
		t.Errorf("expected ID test-001, got %s", pathResp.ID)
	}
}

func TestVTPMGetNVRAMPath_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	pathReq := VTPMGetPathRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&pathReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetNVRAMPath,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMGetNVRAMPath_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetNVRAMPath,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMGetBundlePath_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	pathReq := VTPMGetPathRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&pathReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetBundlePath,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}
