// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fips

import (
	"crypto/fips140"
	"os"
	"path/filepath"
	"testing"
)

// withFIPSActivation puts the keyslot policy in the wanted state for one test
// through the kernel indicator. The policy is always active in a process whose
// Go module runs in FIPS mode, so a test of the inactive policy has to start
// with inModuleMode(t, false), which runs it in a process where it is not.
func withFIPSActivation(t *testing.T, enabled bool) {
	t.Helper()
	if !enabled && fips140.Enabled() {
		t.Fatal("the Go cryptographic module is in FIPS mode, so the keyslot policy cannot be inactive: " +
			"start the top-level test with `if !inModuleMode(t, false) { return }`")
	}
	withKernelIndicator(t, enabled)
}

// withKernelIndicator points the kernel indicator at a fixture for one test and
// restores it afterwards. Test-only: the variable is unexported and this file
// is _test.go, so production has no way to reach it.
func withKernelIndicator(t *testing.T, enabled bool) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fips_enabled")
	value := "0\n"
	if enabled {
		value = "1\n"
	}
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	original := fipsIndicatorPath
	fipsIndicatorPath = path
	t.Cleanup(func() { fipsIndicatorPath = original })

	if IsEnabled() != enabled {
		t.Fatalf("fixture did not take effect: IsEnabled()=%v want %v", IsEnabled(), enabled)
	}
}
