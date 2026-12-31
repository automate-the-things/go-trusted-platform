// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package fips

import (
	"bytes"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"testing"
)

// moduleModeChildEnv marks the child test binary inModuleMode starts.
const moduleModeChildEnv = "GTP_FIPS_MODULE_MODE_CHILD"

// inModuleMode reports whether the calling top-level test should run its body
// in this process. The Go cryptographic module reads GODEBUG=fips140 once, at
// program start, so the test runs again in a child test binary with the wanted
// mode; the parent fails when the child fails, and gets false. A process whose
// module is already out of FIPS mode runs a test of that mode itself.
func inModuleMode(t *testing.T, enabled bool) bool {
	t.Helper()
	if os.Getenv(moduleModeChildEnv) == "1" {
		if fips140.Enabled() != enabled {
			t.Fatalf("child: fips140.Enabled() = %v, want %v", fips140.Enabled(), enabled)
		}
		return true
	}
	if !enabled && !fips140.Enabled() {
		return true
	}
	mode := "off"
	if enabled {
		mode = "on"
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), moduleModeChildEnv+"=1", "GODEBUG=fips140="+mode)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under GODEBUG=fips140=%s: %v\n%s", t.Name(), mode, err, out)
	}
	if bytes.Contains(out, []byte("no tests to run")) || !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("%s under GODEBUG=fips140=%s ran nothing:\n%s", t.Name(), mode, out)
	}
	return false
}

// TestModuleMode_KernelOff_ResolvesPBKDF2 is #4372: with the Go module in FIPS
// mode on a kernel that is not, an unset KDF must not be left to argon2id.
func TestModuleMode_KernelOff_ResolvesPBKDF2(t *testing.T) {
	if !inModuleMode(t, true) {
		return
	}
	withKernelIndicator(t, false)

	resolvers := map[string]func(kdf, hash *string) error{
		"add key": ResolveKeyslotPolicy,
		"format":  ResolveFormatKeyslotPolicy,
	}
	for name, resolve := range resolvers {
		var kdf, hash string
		if err := resolve(&kdf, &hash); err != nil {
			t.Errorf("%s: resolving unset values: %v", name, err)
		}
		if kdf != KDFPBKDF2 || hash != HashSHA256 {
			t.Errorf("%s: resolved %q/%q, want %q/%q", name, kdf, hash, KDFPBKDF2, HashSHA256)
		}
	}
	if got := GetKDF(); got != KDFPBKDF2 {
		t.Errorf("GetKDF() = %q, want %q", got, KDFPBKDF2)
	}
	if got := GetHash(); got != HashSHA256 {
		t.Errorf("GetHash() = %q, want %q", got, HashSHA256)
	}
	if got := GetKDFWithDefault(KDFArgon2id); got != KDFPBKDF2 {
		t.Errorf("GetKDFWithDefault(argon2id) = %q, want %q", got, KDFPBKDF2)
	}
	if got := GetHashWithDefault(HashSHA1); got != HashSHA256 {
		t.Errorf("GetHashWithDefault(sha1) = %q, want %q", got, HashSHA256)
	}
}

func TestModuleMode_KernelOff_RefusesExplicitUnapproved(t *testing.T) {
	if !inModuleMode(t, true) {
		return
	}
	withKernelIndicator(t, false)

	kdfChecks := map[string]func(kdf string) error{
		"ResolveKeyslotPolicy":       func(kdf string) error { h := ""; return ResolveKeyslotPolicy(&kdf, &h) },
		"ResolveFormatKeyslotPolicy": func(kdf string) error { h := ""; return ResolveFormatKeyslotPolicy(&kdf, &h) },
		"ValidateKeyslot":            func(kdf string) error { return ValidateKeyslot(kdf, "") },
		"ValidateKDF":                ValidateKDF,
	}
	for name, check := range kdfChecks {
		for _, kdf := range []string{KDFArgon2id, KDFArgon2i, KDFPBKDF2SHA1} {
			var refused ErrKDFNotApproved
			if err := check(kdf); !errors.As(err, &refused) {
				t.Errorf("%s(%q) = %v, want ErrKDFNotApproved", name, kdf, err)
			}
		}
	}
	hashChecks := map[string]func(hash string) error{
		"ResolveKeyslotPolicy":       func(h string) error { k := KDFPBKDF2; return ResolveKeyslotPolicy(&k, &h) },
		"ResolveFormatKeyslotPolicy": func(h string) error { k := KDFPBKDF2; return ResolveFormatKeyslotPolicy(&k, &h) },
		"ValidateKeyslot":            func(h string) error { return ValidateKeyslot("", h) },
		"ValidateHash":               ValidateHash,
	}
	for name, check := range hashChecks {
		var refused ErrHashNotApproved
		if err := check(HashSHA1); !errors.As(err, &refused) {
			t.Errorf("%s(sha1) = %v, want ErrHashNotApproved", name, err)
		}
	}
}

// TestModuleMode_BothOff_ChangesNothing pins the other side: without either
// switch the caller's values, set or unset, pass through.
func TestModuleMode_BothOff_ChangesNothing(t *testing.T) {
	if !inModuleMode(t, false) {
		return
	}
	withKernelIndicator(t, false)

	for _, want := range []string{"", KDFArgon2id} {
		kdf, hash := want, ""
		if err := ResolveKeyslotPolicy(&kdf, &hash); err != nil || kdf != want || hash != "" {
			t.Errorf("ResolveKeyslotPolicy(%q) = %q/%q, %v; want it unchanged", want, kdf, hash, err)
		}
		kdf, hash = want, ""
		if err := ResolveFormatKeyslotPolicy(&kdf, &hash); err != nil || kdf != want || hash != "" {
			t.Errorf("ResolveFormatKeyslotPolicy(%q) = %q/%q, %v; want it unchanged", want, kdf, hash, err)
		}
	}
	if got := GetKDF(); got != KDFArgon2id {
		t.Errorf("GetKDF() = %q, want %q", got, KDFArgon2id)
	}
}
