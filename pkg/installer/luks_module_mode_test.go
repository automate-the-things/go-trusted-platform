// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package installer

import (
	"bytes"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
)

// TestResolveLUKSAlgorithms_ModuleMode: without --fips, the Go module's FIPS
// mode applies the installer's FIPS restriction (#4372). The module reads
// GODEBUG=fips140 at program start, so the body runs in a child test binary.
func TestResolveLUKSAlgorithms_ModuleMode(t *testing.T) {
	const childEnv = "GTP_INSTALLER_MODULE_MODE_CHILD"
	if os.Getenv(childEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
		cmd.Env = append(os.Environ(), childEnv+"=1", "GODEBUG=fips140=on")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("under GODEBUG=fips140=on: %v\n%s", err, out)
		}
		if bytes.Contains(out, []byte("no tests to run")) || !bytes.Contains(out, []byte("PASS")) {
			t.Fatalf("under GODEBUG=fips140=on ran nothing:\n%s", out)
		}
		return
	}
	if !fips140.Enabled() {
		t.Fatal("child: the Go module is not in FIPS mode")
	}

	kdf, hash, substituted, err := resolveLUKSAlgorithms(&EncryptionConfig{})
	if err != nil || kdf != fips.KDFPBKDF2 || hash != fips.HashSHA256 || substituted != "" {
		t.Errorf("unset = %q/%q, substituted %q, %v; want pbkdf2/sha256", kdf, hash, substituted, err)
	}
	kdf, _, substituted, err = resolveLUKSAlgorithms(&EncryptionConfig{PBKDF: fips.KDFArgon2id})
	if err != nil || kdf != fips.KDFPBKDF2 || substituted != fips.KDFArgon2id {
		t.Errorf("argon2id = %q, substituted %q, %v; want pbkdf2 in place of argon2id", kdf, substituted, err)
	}
	var refused fips.ErrHashNotApproved
	if _, _, _, err = resolveLUKSAlgorithms(&EncryptionConfig{Hash: fips.HashSHA1}); !errors.As(err, &refused) {
		t.Errorf("sha1 = %v, want ErrHashNotApproved", err)
	}
}
