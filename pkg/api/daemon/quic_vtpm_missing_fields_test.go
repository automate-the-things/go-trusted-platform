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

func TestVTPMQuote_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	quoteReq := VTPMQuoteRequest{
		BundleID: "",
		Nonce:    []byte("nonce"),
		PCRs:     []int{0},
	}
	payload, err := quicwire.EncodePayload(&quoteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMQuote,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMQuote_MissingNonce(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	mockSvc.running["test-001"] = true

	quoteReq := VTPMQuoteRequest{
		BundleID: "test-001",
		Nonce:    nil,
		PCRs:     []int{0},
	}
	payload, err := quicwire.EncodePayload(&quoteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMQuote,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMSeal_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	sealReq := VTPMSealRequest{
		BundleID: "",
		Data:     []byte("data"),
	}
	payload, err := quicwire.EncodePayload(&sealReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMSeal,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMUnseal_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	unsealReq := VTPMUnsealRequest{
		BundleID:   "",
		SealedData: []byte("sealed"),
	}
	payload, err := quicwire.EncodePayload(&unsealReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMUnseal,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMUnseal_MissingSealedData(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	mockSvc.running["test-001"] = true

	unsealReq := VTPMUnsealRequest{
		BundleID:   "test-001",
		SealedData: nil,
	}
	payload, err := quicwire.EncodePayload(&unsealReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMUnseal,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMExtendPCR_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	extendReq := VTPMExtendPCRRequest{
		BundleID: "",
		PCRIndex: 7,
		Data:     []byte("data"),
	}
	payload, err := quicwire.EncodePayload(&extendReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExtendPCR,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMExtendPCR_MissingData(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	mockSvc.running["test-001"] = true

	extendReq := VTPMExtendPCRRequest{
		BundleID: "test-001",
		PCRIndex: 7,
		Data:     nil,
	}
	payload, err := quicwire.EncodePayload(&extendReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMExtendPCR,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMReadPCR_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	readReq := VTPMReadPCRRequest{
		BundleID: "",
		PCRIndex: 0,
	}
	payload, err := quicwire.EncodePayload(&readReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMReadPCR,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMStart_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	startReq := VTPMStartRequest{BundleID: ""}
	payload, err := quicwire.EncodePayload(&startReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMStart,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMStop_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	stopReq := VTPMStopRequest{BundleID: ""}
	payload, err := quicwire.EncodePayload(&stopReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMStop,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMValidateBundle_MissingID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	validateReq := VTPMValidateBundleRequest{ID: ""}
	payload, err := quicwire.EncodePayload(&validateReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMValidateBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMValidateBundle_Invalid(t *testing.T) {
	handler, _ := createQUICTestHandler()
	handler.SetVTPMService(validateStub(vtpm.ErrChecksumMismatch{File: "tpm/state"}))
	ctx := context.Background()

	validateReq := VTPMValidateBundleRequest{ID: "damaged"}
	payload, err := quicwire.EncodePayload(&validateReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMValidateBundle,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var validateResp VTPMValidateBundleResponse
	if err := quicwire.DecodePayload(resp.Payload, &validateResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if validateResp.Valid {
		t.Error("expected bundle to be invalid")
	}
	if len(validateResp.Errors) == 0 {
		t.Error("expected validation errors")
	}
}
