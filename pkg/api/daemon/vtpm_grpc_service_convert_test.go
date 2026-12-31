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
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestVTPMServiceServer_protoToListOptions_NilInput(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.protoToListOptions(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_protoToListOptions_WithValues(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	protoOpts := &platformv1.ListBundleOptions{
		Mode:   platformv1.BundleMode_BUNDLE_MODE_TEMPLATE,
		Limit:  50,
		Offset: 10,
	}

	result := server.protoToListOptions(protoOpts)
	if result == nil {
		t.Fatal("expected non-nil result")
	}

	if result.Mode != vtpm.BundleModeTemplate {
		t.Errorf("expected mode template, got %v", result.Mode)
	}

	if result.Limit != 50 {
		t.Errorf("expected limit 50, got %d", result.Limit)
	}

	if result.Offset != 10 {
		t.Errorf("expected offset 10, got %d", result.Offset)
	}
}

func TestVTPMServiceServer_ekCertInfoToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.ekCertInfoToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_secureBootKeyInfoToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.secureBootKeyInfoToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_secureBootKeyPathsToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.secureBootKeyPathsToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_manifestToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.manifestToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_tpmStateToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.tpmStateToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

func TestVTPMServiceServer_ovmfStateToProto_Nil(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	result := server.ovmfStateToProto(nil)
	if result != nil {
		t.Errorf("expected nil result for nil input, got %v", result)
	}
}

// Test template with all fields populated
func TestVTPMServiceServer_templateToProto_Complete(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	now := time.Now()
	template := &vtpm.Template{
		ID:                "template-123",
		Description:       "Test template",
		EKAlgorithm:       vtpm.EKAlgorithmECC,
		SecureBootEnabled: true,
		CreatedAt:         now,
	}

	result := server.templateToProto(template)

	if result.Id != "template-123" {
		t.Errorf("expected ID template-123, got %s", result.Id)
	}

	if result.Description != "Test template" {
		t.Errorf("expected description 'Test template', got %s", result.Description)
	}

	if result.EkAlgorithm != platformv1.EKAlgorithm_EK_ALGORITHM_ECC {
		t.Errorf("expected ECC algorithm, got %v", result.EkAlgorithm)
	}

	if !result.SecureBootEnabled {
		t.Error("expected secure boot to be enabled")
	}
}

// Test bundle with nil nested structs
func TestVTPMServiceServer_bundleToProto_NilNestedStructs(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	now := time.Now()
	bundle := &vtpm.Bundle{
		ID:        "bundle-123",
		Mode:      vtpm.BundleModePreAssigned,
		CreatedAt: now,
		// All nested structs are nil
		Manifest:       nil,
		TPMState:       nil,
		OVMFState:      nil,
		SecureBootKeys: nil,
	}

	result := server.bundleToProto(bundle)

	if result.Id != "bundle-123" {
		t.Errorf("expected ID bundle-123, got %s", result.Id)
	}

	if result.Manifest != nil {
		t.Error("expected nil manifest")
	}

	if result.TpmState != nil {
		t.Error("expected nil tpm state")
	}

	if result.OvmfState != nil {
		t.Error("expected nil ovmf state")
	}

	if result.SecureBootKeys != nil {
		t.Error("expected nil secure boot keys")
	}
}

// Test manifest with nil nested structs
func TestVTPMServiceServer_manifestToProto_NilNestedStructs(t *testing.T) {
	server := NewVTPMServiceServer(&mockVTPMService{}, vtpmTestLogger())

	now := time.Now()
	manifest := &vtpm.Manifest{
		Version:   "1.0",
		ID:        "bundle-123",
		CreatedAt: now,
		// Nil nested structs
		EKCertificate:  nil,
		SecureBootKeys: nil,
	}

	result := server.manifestToProto(manifest)

	if result.Version != "1.0" {
		t.Errorf("expected version 1.0, got %s", result.Version)
	}

	if result.EkCertificate != nil {
		t.Error("expected nil EK certificate")
	}

	if result.SecureBootKeys != nil {
		t.Error("expected nil secure boot keys")
	}
}
