// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.

package daemon

import "testing"

func TestCoverageFinalContainsVTPMErrorPattern(t *testing.T) {
	t.Parallel()

	if !containsVTPMErrorPattern("vtpm not found", "not found") {
		t.Error("should find 'not found' in 'vtpm not found'")
	}
	if containsVTPMErrorPattern("vtpm error", "not found") {
		t.Error("should not find 'not found' in 'vtpm error'")
	}
	if containsVTPMErrorPattern("", "x") {
		t.Error("should not match empty string")
	}
	if !containsVTPMErrorPattern("multiple patterns here", "not", "patterns") {
		t.Error("should match one of multiple patterns")
	}
}
