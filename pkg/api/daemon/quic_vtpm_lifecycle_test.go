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
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// handleVTPMIsRunning Tests
// =============================================================================

func TestVTPMIsRunning_Success_Running(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}
	mockSvc.running["test-001"] = true

	checkReq := VTPMIsRunningRequest{BundleID: "test-001"}
	payload, err := quicwire.EncodePayload(&checkReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMIsRunning,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var isRunningResp VTPMIsRunningResponse
	if err := quicwire.DecodePayload(resp.Payload, &isRunningResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !isRunningResp.Running {
		t.Error("expected vTPM to be running")
	}
	if isRunningResp.BundleID != "test-001" {
		t.Errorf("expected bundle ID test-001, got %s", isRunningResp.BundleID)
	}
}

func TestVTPMIsRunning_Success_NotRunning(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}

	checkReq := VTPMIsRunningRequest{BundleID: "test-001"}
	payload, err := quicwire.EncodePayload(&checkReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMIsRunning,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var isRunningResp VTPMIsRunningResponse
	if err := quicwire.DecodePayload(resp.Payload, &isRunningResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if isRunningResp.Running {
		t.Error("expected vTPM to not be running")
	}
}

func TestVTPMIsRunning_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	checkReq := VTPMIsRunningRequest{BundleID: ""}
	payload, err := quicwire.EncodePayload(&checkReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMIsRunning,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMIsRunning_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMIsRunning,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMIsRunning_NilService(t *testing.T) {
	logger := logging.NewLogger(slog.LevelDebug, nil)
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	checkReq := VTPMIsRunningRequest{BundleID: "test-001"}
	payload, err := quicwire.EncodePayload(&checkReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMIsRunning,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusUnavailable {
		t.Errorf("expected status Unavailable, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// handleVTPMCreate Tests
// =============================================================================

func TestVTPMCreate_Success(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	createReq := VTPMCreateRequest{
		Hostname:          "test-vm",
		EKAlgorithm:       "RSA",
		SecureBootEnabled: true,
		Labels:            map[string]string{"env": "test"},
	}
	payload, err := quicwire.EncodePayload(&createReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCreate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var createResp VTPMCreateResponse
	if err := quicwire.DecodePayload(resp.Payload, &createResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if createResp.BundleID == "" {
		t.Error("expected bundle ID to be non-empty")
	}
	if createResp.Hostname != "test-vm" {
		t.Errorf("expected hostname test-vm, got %s", createResp.Hostname)
	}
}

func TestVTPMCreate_WithECCAlgorithm(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	createReq := VTPMCreateRequest{
		Hostname:    "test-vm-ecc",
		EKAlgorithm: "ECC",
	}
	payload, err := quicwire.EncodePayload(&createReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCreate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}
}

// TestVTPMCreate_EKAlgorithm guards the coercion bug: "ECDSA" (and any other
// undocumented value) used to be accepted, and anything not ECC became RSA.
// Only RSA and ECC are accepted, in any case.
func TestVTPMCreate_EKAlgorithm(t *testing.T) {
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

			payload, err := quicwire.EncodePayload(&VTPMCreateRequest{
				Hostname:    "test-vm-" + strings.ToLower(tt.algorithm),
				EKAlgorithm: tt.algorithm,
			})
			if err != nil {
				t.Fatalf("failed to encode payload: %v", err)
			}

			resp := handler.HandleRequest(context.Background(), &quicwire.Request{
				Opcode:  quicwire.OpVTPMCreate,
				Payload: payload,
			})
			if resp.Status != tt.want {
				t.Errorf("status = %s, want %s", quicwire.StatusToString(resp.Status), quicwire.StatusToString(tt.want))
			}
		})
	}
}

func TestVTPMCreate_MissingHostname(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	createReq := VTPMCreateRequest{
		Hostname: "",
	}
	payload, err := quicwire.EncodePayload(&createReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCreate,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMCreate_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMCreate,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// handleVTPMDelete Tests
// =============================================================================

func TestVTPMDelete_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["test-001"] = &vtpm.Bundle{ID: "test-001"}

	deleteReq := VTPMDeleteRequest{BundleID: "test-001"}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDelete,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var deleteResp VTPMDeleteResponse
	if err := quicwire.DecodePayload(resp.Payload, &deleteResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !deleteResp.Deleted {
		t.Error("expected bundle to be deleted")
	}
	if deleteResp.BundleID != "test-001" {
		t.Errorf("expected bundle ID test-001, got %s", deleteResp.BundleID)
	}
}

func TestVTPMDelete_NotFound(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	deleteReq := VTPMDeleteRequest{BundleID: "nonexistent"}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDelete,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusNotFound {
		t.Errorf("expected status NotFound, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMDelete_MissingBundleID(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	deleteReq := VTPMDeleteRequest{BundleID: ""}
	payload, err := quicwire.EncodePayload(&deleteReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDelete,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidArgument {
		t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMDelete_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMDelete,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// handleVTPMList Tests
// =============================================================================

func TestVTPMList_Success(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["bundle-1"] = &vtpm.Bundle{
		ID:        "bundle-1",
		Mode:      vtpm.BundleModePreAssigned,
		CreatedAt: time.Now(),
		Manifest: &vtpm.Manifest{
			Hostname:          "vm-1",
			EKAlgorithm:       vtpm.EKAlgorithmRSA,
			SecureBootEnabled: true,
		},
	}
	mockSvc.bundles["bundle-2"] = &vtpm.Bundle{
		ID:        "bundle-2",
		Mode:      vtpm.BundleModeTemplate,
		CreatedAt: time.Now(),
		Manifest: &vtpm.Manifest{
			Hostname:          "vm-2",
			EKAlgorithm:       vtpm.EKAlgorithmECC,
			SecureBootEnabled: false,
		},
	}
	mockSvc.running["bundle-1"] = true

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMList,
		Payload: nil,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var listResp VTPMListResponse
	if err := quicwire.DecodePayload(resp.Payload, &listResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if listResp.Total != 2 {
		t.Errorf("expected 2 bundles, got %d", listResp.Total)
	}
}

func TestVTPMList_WithModeFilter(t *testing.T) {
	handler, mockSvc := createQUICTestHandler()
	ctx := context.Background()

	mockSvc.bundles["bundle-1"] = &vtpm.Bundle{
		ID:   "bundle-1",
		Mode: vtpm.BundleModePreAssigned,
	}
	mockSvc.bundles["bundle-2"] = &vtpm.Bundle{
		ID:   "bundle-2",
		Mode: vtpm.BundleModeTemplate,
	}

	listReq := VTPMListRequest{Mode: string(vtpm.BundleModePreAssigned)}
	payload, err := quicwire.EncodePayload(&listReq)
	if err != nil {
		t.Fatalf("failed to encode payload: %v", err)
	}

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMList,
		Payload: payload,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var listResp VTPMListResponse
	if err := quicwire.DecodePayload(resp.Payload, &listResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if listResp.Total != 1 {
		t.Errorf("expected 1 bundle after filtering, got %d", listResp.Total)
	}
}

func TestVTPMList_EmptyResult(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMList,
		Payload: nil,
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusOK {
		t.Errorf("expected status OK, got %s", quicwire.StatusToString(resp.Status))
	}

	var listResp VTPMListResponse
	if err := quicwire.DecodePayload(resp.Payload, &listResp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if listResp.Total != 0 {
		t.Errorf("expected 0 bundles, got %d", listResp.Total)
	}
}

func TestVTPMList_InvalidPayload(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpVTPMList,
		Payload: []byte{0xFF, 0xFF, 0xFF},
	}

	resp := handler.HandleRequest(ctx, req)
	if resp.Status != quicwire.StatusInvalidRequest {
		t.Errorf("expected status InvalidRequest, got %s", quicwire.StatusToString(resp.Status))
	}
}
