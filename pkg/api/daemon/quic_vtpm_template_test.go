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
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// handleVTPMDeleteTemplate Tests
// =============================================================================

func TestVTPMDeleteTemplate_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.templates["test-template"] = &vtpm.Template{ID: "test-template"}

	deleteReq := VTPMDeleteTemplateRequest{ID: "test-template"}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDeleteTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var deleteResp VTPMDeleteTemplateResponse
	if err := quicwire.DecodePayload(resp.Payload, &deleteResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !deleteResp.Deleted {
		t.Error("expected template to be deleted")
	}
	if deleteResp.ID != "test-template" {
		t.Errorf("expected template ID test-template, got %s", deleteResp.ID)
	}
}

func TestVTPMDeleteTemplate_NotFound(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	deleteReq := VTPMDeleteTemplateRequest{ID: "nonexistent"}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDeleteTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusNotFound {
		t.Errorf("expected status NotFound, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMDeleteTemplate_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	deleteReq := VTPMDeleteTemplateRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDeleteTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMDeleteTemplate_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDeleteTemplate,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// Additional Edge Case Tests
// =============================================================================

func TestVTPMCloneTemplate_MissingTemplateID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	cloneReq := VTPMCloneTemplateRequest{
		TemplateID: "",
		Hostname:   "new-vm",
	}
	payload, err := quicwire.EncodePayload(&cloneReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCloneTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMCloneTemplate_MissingHostname(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.templates["base-template"] = &vtpm.Template{ID: "base-template"}

	cloneReq := VTPMCloneTemplateRequest{
		TemplateID: "base-template",
		Hostname:   "",
	}
	payload, err := quicwire.EncodePayload(&cloneReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCloneTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMGetTemplate_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	getReq := VTPMGetTemplateRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&getReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMGetTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMCreateTemplate_WithECCAlgorithm(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	createReq := VTPMCreateTemplateRequest{
		ID:          "test-template-ecc",
		Description: "Test ECC template",
		EKAlgorithm: "ECC",
	}
	payload, err := quicwire.EncodePayload(&createReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCreateTemplate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}
}

// TestVTPMCreateTemplate_EKAlgorithm is TestVTPMCreate_EKAlgorithm for
// templates.
func TestVTPMCreateTemplate_EKAlgorithm(t *testing.T) {
	tests := []struct {
		algorithm string
		want      byte
	}{
		{"ecc", quicwire.StatusOK},
		{"ECDSA", quicwire.StatusInvalidArgument},
		{"DSA", quicwire.StatusInvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			handler, _ := createQUICTestHandler()

			payload, err := quicwire.EncodePayload(&VTPMCreateTemplateRequest{
				ID:          "test-template-" + strings.ToLower(tt.algorithm),
				EKAlgorithm: tt.algorithm,
			})
			if err != nil {
				t.Fatalf("failed to encode payload: %v", err)
			}

			resp := handler.HandleRequest(context.Background(), &quicwire.Request{
				Opcode:  quicwire.OpVTPMCreateTemplate,
				Payload: payload,
			})
			if resp.Status != tt.want {
				t.Errorf("status = %s, want %s", quicwire.StatusToString(resp.Status), quicwire.StatusToString(tt.want))
			}
		})
	}
}
