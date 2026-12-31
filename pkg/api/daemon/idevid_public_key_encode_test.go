// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import "testing"

func TestCoverageFinalEncodePublicKeyPEM(t *testing.T) {
	t.Parallel()
	result, err := encodePublicKeyPEM(nil)
	if err == nil {
		t.Error("expected an error for a key without attributes")
	}
	if result != "" {
		t.Errorf("expected empty string, got %q", result)
	}
}
