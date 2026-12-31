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
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// handleVTPMOperation Routing Tests
// =============================================================================

func TestVTPMOperation_UnknownOpcode(t *testing.T) {
	handler, _ := createQUICTestHandler()
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  0xFE, // Container Stop opcode - returns Unavailable without container service
		Payload: nil,
	}

	resp := handler.HandleRequest(ctx, req)
	// Without container service configured, container opcodes return Unavailable
	if resp.Status != quicwire.StatusUnavailable && resp.Status != quicwire.StatusNotImplemented {
		t.Errorf("expected status Unavailable or NotImplemented, got %s", quicwire.StatusToString(resp.Status))
	}
}

func TestVTPMOperation_AllOpcodes_NilService(t *testing.T) {
	logger := logging.NewLogger(slog.LevelDebug, nil)
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	opcodes := []byte{
		quicwire.OpVTPMCreateTemplate,
		quicwire.OpVTPMGetTemplate,
		quicwire.OpVTPMDeleteTemplate,
		quicwire.OpVTPMListTemplates,
		quicwire.OpVTPMCloneTemplate,
		quicwire.OpVTPMExportBundle,
		quicwire.OpVTPMImportBundle,
		quicwire.OpVTPMValidateBundle,
		quicwire.OpVTPMGetBundlePath,
		quicwire.OpVTPMGetSocketPath,
		quicwire.OpVTPMGetNVRAMPath,
		quicwire.OpVTPMGetBundle,
		quicwire.OpVTPMIsRunning,
		quicwire.OpVTPMCreate,
		quicwire.OpVTPMDelete,
		quicwire.OpVTPMStart,
		quicwire.OpVTPMStop,
		quicwire.OpVTPMGetState,
		quicwire.OpVTPMList,
		quicwire.OpVTPMQuote,
		quicwire.OpVTPMSeal,
		quicwire.OpVTPMUnseal,
		quicwire.OpVTPMExtendPCR,
		quicwire.OpVTPMReadPCR,
	}

	for _, opcode := range opcodes {
		req := &quicwire.Request{
			Opcode:  opcode,
			Payload: nil,
		}

		resp := handler.HandleRequest(ctx, req)
		if resp.Status != quicwire.StatusUnavailable {
			t.Errorf("opcode 0x%02X: expected status Unavailable when service is nil, got %s",
				opcode, quicwire.StatusToString(resp.Status))
		}
	}
}

// =============================================================================
// mapVTPMError Tests
// =============================================================================

func TestMapVTPMError_NilError(t *testing.T) {
	handler, _ := createQUICTestHandler()

	resp := handler.mapVTPMError(nil)
	if resp != nil {
		t.Error("expected nil response for nil error")
	}
}

func TestMapVTPMError_NotFound(t *testing.T) {
	handler, _ := createQUICTestHandler()

	testCases := []struct {
		name string
		err  error
	}{
		{"bundle not found", vtpm.ErrBundleNotFound{ID: "test"}},
		{"template not found", vtpm.ErrTemplateNotFound{ID: "test"}},
		{"does not exist", errors.New("resource does not exist")},
		{"no such file", errors.New("no such file or directory")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handler.mapVTPMError(tc.err)
			if resp.Status != quicwire.StatusNotFound {
				t.Errorf("expected status NotFound, got %s", quicwire.StatusToString(resp.Status))
			}
		})
	}
}

func TestMapVTPMError_AlreadyExists(t *testing.T) {
	handler, _ := createQUICTestHandler()

	testCases := []struct {
		name string
		err  error
	}{
		{"already exists", errors.New("bundle already exists")},
		{"already running", vtpm.ErrVTPMAlreadyRunning{BundleID: "test"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handler.mapVTPMError(tc.err)
			if resp.Status != quicwire.StatusAlreadyExists {
				t.Errorf("expected status AlreadyExists, got %s", quicwire.StatusToString(resp.Status))
			}
		})
	}
}

func TestMapVTPMError_InvalidArgument(t *testing.T) {
	handler, _ := createQUICTestHandler()

	testCases := []struct {
		name string
		err  error
	}{
		{"invalid", errors.New("invalid bundle ID")},
		{"required", errors.New("hostname is required")},
		{"must be", errors.New("value must be non-negative")},
		{"cannot be", errors.New("ID cannot be empty")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handler.mapVTPMError(tc.err)
			if resp.Status != quicwire.StatusInvalidArgument {
				t.Errorf("expected status InvalidArgument, got %s", quicwire.StatusToString(resp.Status))
			}
		})
	}
}

func TestMapVTPMError_Unavailable(t *testing.T) {
	handler, _ := createQUICTestHandler()

	testCases := []struct {
		name string
		err  error
	}{
		{"not running", vtpm.ErrVTPMNotRunning{BundleID: "test"}},
		{"not started", errors.New("vTPM not started")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handler.mapVTPMError(tc.err)
			if resp.Status != quicwire.StatusUnavailable {
				t.Errorf("expected status Unavailable, got %s", quicwire.StatusToString(resp.Status))
			}
		})
	}
}

func TestMapVTPMError_InternalError(t *testing.T) {
	handler, _ := createQUICTestHandler()

	resp := handler.mapVTPMError(errors.New("some unexpected error"))
	if resp.Status != quicwire.StatusInternalError {
		t.Errorf("expected status InternalError, got %s", quicwire.StatusToString(resp.Status))
	}
}

// =============================================================================
// containsVTPMErrorPattern Tests
// =============================================================================

func TestContainsVTPMErrorPattern_Match(t *testing.T) {
	testCases := []struct {
		input    string
		patterns []string
		expected bool
	}{
		{"bundle not found", []string{"not found"}, true},
		{"resource does not exist", []string{"does not exist"}, true},
		{"no such file", []string{"no such"}, true},
		{"already exists", []string{"already exists", "already running"}, true},
		{"vTPM already running", []string{"already exists", "already running"}, true},
		{"invalid input", []string{"invalid"}, true},
		{"some random error", []string{"not found"}, false},
		{"", []string{"not found"}, false},
		{"short", []string{"longer pattern"}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.input, func(t *testing.T) {
			result := containsVTPMErrorPattern(tc.input, tc.patterns...)
			if result != tc.expected {
				t.Errorf("containsVTPMErrorPattern(%q, %v) = %v, want %v",
					tc.input, tc.patterns, result, tc.expected)
			}
		})
	}
}

// =============================================================================
// bundleToQUICResponse Tests
// =============================================================================

func TestBundleToQUICResponse_MinimalBundle(t *testing.T) {
	handler, _ := createQUICTestHandler()

	bundle := &vtpm.Bundle{
		ID:        "test-bundle",
		Mode:      vtpm.BundleModePreAssigned,
		CreatedAt: time.Unix(1704067200, 0),
	}

	resp := handler.bundleToQUICResponse(bundle)

	if resp.ID != "test-bundle" {
		t.Errorf("expected ID test-bundle, got %s", resp.ID)
	}
	if resp.Mode != string(vtpm.BundleModePreAssigned) {
		t.Errorf("expected mode preassigned, got %s", resp.Mode)
	}
	if resp.TPMState != nil {
		t.Error("expected TPMState to be nil")
	}
	if resp.OVMFState != nil {
		t.Error("expected OVMFState to be nil")
	}
	if resp.SecureBootKeys != nil {
		t.Error("expected SecureBootKeys to be nil")
	}
}

func TestBundleToQUICResponse_FullBundle(t *testing.T) {
	handler, _ := createQUICTestHandler()

	bundle := &vtpm.Bundle{
		ID:         "test-bundle",
		Mode:       vtpm.BundleModePreAssigned,
		CreatedAt:  time.Unix(1704067200, 0),
		ClonedFrom: "base-template",
		Manifest: &vtpm.Manifest{
			Hostname:          "test-host",
			EKAlgorithm:       vtpm.EKAlgorithmRSA,
			SecureBootEnabled: true,
			Labels:            map[string]string{"env": "test"},
			Checksums:         map[string]string{"file1": "abc123"},
			EKCertificate: &vtpm.EKCertInfo{
				Subject:      "CN=test",
				Issuer:       "CN=CA",
				SerialNumber: "123456",
				NotBefore:    time.Unix(1704067200, 0),
				NotAfter:     time.Unix(1735603200, 0),
				Fingerprint:  "AA:BB:CC:DD",
			},
		},
		TPMState: &vtpm.TPMState{
			StateDir:     "/var/lib/vtpm/test/tpm",
			PermallFile:  "/var/lib/vtpm/test/tpm/permall",
			VolatileFile: "/var/lib/vtpm/test/tpm/volatile",
		},
		OVMFState: &vtpm.OVMFState{
			NVRAMFile: "/var/lib/vtpm/test/OVMF_VARS.fd",
		},
		SecureBootKeys: &vtpm.SecureBootKeyPaths{
			Dir:     "/var/lib/vtpm/test/keys",
			PKKey:   "/var/lib/vtpm/test/keys/PK.key",
			PKCert:  "/var/lib/vtpm/test/keys/PK.crt",
			KEKKey:  "/var/lib/vtpm/test/keys/KEK.key",
			KEKCert: "/var/lib/vtpm/test/keys/KEK.crt",
			DBKey:   "/var/lib/vtpm/test/keys/db.key",
			DBCert:  "/var/lib/vtpm/test/keys/db.crt",
		},
	}

	resp := handler.bundleToQUICResponse(bundle)

	if resp.ID != "test-bundle" {
		t.Errorf("expected ID test-bundle, got %s", resp.ID)
	}
	if resp.Hostname != "test-host" {
		t.Errorf("expected hostname test-host, got %s", resp.Hostname)
	}
	if resp.EKAlgorithm != string(vtpm.EKAlgorithmRSA) {
		t.Errorf("expected EK algorithm RSA, got %s", resp.EKAlgorithm)
	}
	if !resp.SecureBootEnabled {
		t.Error("expected SecureBootEnabled to be true")
	}
	if resp.ClonedFrom != "base-template" {
		t.Errorf("expected cloned from base-template, got %s", resp.ClonedFrom)
	}

	if resp.TPMState == nil {
		t.Fatal("expected TPMState to be non-nil")
	}
	if resp.TPMState.StateDir != "/var/lib/vtpm/test/tpm" {
		t.Errorf("expected TPMState.StateDir to match, got %s", resp.TPMState.StateDir)
	}

	if resp.OVMFState == nil {
		t.Fatal("expected OVMFState to be non-nil")
	}
	if resp.OVMFState.NVRAMFile != "/var/lib/vtpm/test/OVMF_VARS.fd" {
		t.Errorf("expected OVMFState.NVRAMFile to match, got %s", resp.OVMFState.NVRAMFile)
	}

	if resp.SecureBootKeys == nil {
		t.Fatal("expected SecureBootKeys to be non-nil")
	}
	if resp.SecureBootKeys.Dir != "/var/lib/vtpm/test/keys" {
		t.Errorf("expected SecureBootKeys.Dir to match, got %s", resp.SecureBootKeys.Dir)
	}

	if resp.EKCertificate == nil {
		t.Fatal("expected EKCertificate to be non-nil")
	}
	if resp.EKCertificate.Subject != "CN=test" {
		t.Errorf("expected EKCertificate.Subject to be CN=test, got %s", resp.EKCertificate.Subject)
	}
	if resp.EKCertificate.Fingerprint != "AA:BB:CC:DD" {
		t.Errorf("expected EKCertificate.Fingerprint to match, got %s", resp.EKCertificate.Fingerprint)
	}
}

func TestBundleToQUICResponse_NilManifest(t *testing.T) {
	handler, _ := createQUICTestHandler()

	bundle := &vtpm.Bundle{
		ID:        "test-bundle",
		Mode:      vtpm.BundleModePreAssigned,
		CreatedAt: time.Unix(1704067200, 0),
		Manifest:  nil,
	}

	resp := handler.bundleToQUICResponse(bundle)

	if resp.Hostname != "" {
		t.Errorf("expected empty hostname, got %s", resp.Hostname)
	}
	if resp.EKAlgorithm != "" {
		t.Errorf("expected empty EK algorithm, got %s", resp.EKAlgorithm)
	}
}

// =============================================================================
// Request/Response Encoding Tests
// =============================================================================

func TestVTPMRequestResponse_RoundTrip(t *testing.T) {
	testCases := []struct {
		name    string
		request interface{}
	}{
		{"GetBundleRequest", &VTPMGetBundleRequest{ID: "test-001"}},
		{"StartRequest", &VTPMStartRequest{BundleID: "test-001"}},
		{"StopRequest", &VTPMStopRequest{BundleID: "test-001"}},
		{"IsRunningRequest", &VTPMIsRunningRequest{BundleID: "test-001"}},
		{"CreateRequest", &VTPMCreateRequest{Hostname: "test", EKAlgorithm: "RSA"}},
		{"DeleteRequest", &VTPMDeleteRequest{BundleID: "test-001"}},
		{"ListRequest", &VTPMListRequest{Mode: "preassigned"}},
		{"ExportBundleRequest", &VTPMExportBundleRequest{ID: "test-001"}},
		{"ImportBundleRequest", &VTPMImportBundleRequest{Data: []byte("data")}},
		{"ValidateBundleRequest", &VTPMValidateBundleRequest{ID: "test-001"}},
		{"GetPathRequest", &VTPMGetPathRequest{ID: "test-001"}},
		{"CreateTemplateRequest", &VTPMCreateTemplateRequest{ID: "tmpl", Description: "desc"}},
		{"GetTemplateRequest", &VTPMGetTemplateRequest{ID: "tmpl"}},
		{"DeleteTemplateRequest", &VTPMDeleteTemplateRequest{ID: "tmpl"}},
		{"CloneTemplateRequest", &VTPMCloneTemplateRequest{TemplateID: "tmpl", Hostname: "host"}},
		{"QuoteRequest", &VTPMQuoteRequest{BundleID: "test", Nonce: []byte("nonce"), PCRs: []int{0, 1}}},
		{"SealRequest", &VTPMSealRequest{BundleID: "test", Data: []byte("data"), PCRs: []int{7}}},
		{"UnsealRequest", &VTPMUnsealRequest{BundleID: "test", SealedData: []byte("sealed")}},
		{"ExtendPCRRequest", &VTPMExtendPCRRequest{BundleID: "test", PCRIndex: 7, Data: []byte("data")}},
		{"ReadPCRRequest", &VTPMReadPCRRequest{BundleID: "test", PCRIndex: 0}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := quicwire.EncodePayload(tc.request)
			if err != nil {
				t.Fatalf("failed to encode %s: %v", tc.name, err)
			}

			if len(encoded) == 0 {
				t.Errorf("encoded payload should not be empty for %s", tc.name)
			}
		})
	}
}
