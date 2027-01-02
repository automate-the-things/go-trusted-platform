// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package luks

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	goluks "github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
)

// moduleModeChildEnv marks the child test binary inModuleMode starts.
const moduleModeChildEnv = "GTP_LUKS_MODULE_MODE_CHILD"

// inModuleMode reports whether the calling top-level test should run its body
// in this process. The Go cryptographic module reads GODEBUG=fips140 once, at
// program start, so the test runs again in a child test binary with the wanted
// mode; the parent fails when the child fails, and gets false.
func inModuleMode(t *testing.T, enabled bool) bool {
	t.Helper()
	if os.Getenv(moduleModeChildEnv) == "1" {
		if fips140.Enabled() != enabled {
			t.Fatalf("child: fips140.Enabled() = %v, want %v", fips140.Enabled(), enabled)
		}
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

// blankImage creates a sparse image file with no LUKS header.
func blankImage(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("create image: %v", err)
	}
	if err := os.Truncate(path, 32<<20); err != nil {
		t.Fatalf("size image: %v", err)
	}
	return path
}

// wantKDFs compares the KDF type of every keyslot in the header with want,
// which is keyed by slot number, and the hash of each PBKDF2 slot with SHA-256.
func wantKDFs(t *testing.T, path string, want map[string]string) {
	t.Helper()
	_, metadata, err := goluks.ReadHeader(path)
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if len(metadata.Keyslots) != len(want) {
		t.Errorf("header has %d keyslots, want %d", len(metadata.Keyslots), len(want))
	}
	for id, kdf := range want {
		slot := metadata.Keyslots[id]
		if slot == nil || slot.KDF == nil {
			t.Errorf("keyslot %s is missing or has no KDF", id)
			continue
		}
		if slot.KDF.Type != kdf {
			t.Errorf("keyslot %s KDF = %q, want %q", id, slot.KDF.Type, kdf)
		}
		if kdf == fips.KDFPBKDF2 && slot.KDF.Hash != fips.HashSHA256 {
			t.Errorf("keyslot %s hash = %q, want %q", id, slot.KDF.Hash, fips.HashSHA256)
		}
	}
}

// TestModuleMode_HandlerWritesPBKDF2 reads the KDF back from the header after
// a format and an add-key that name none (#4372).
func TestModuleMode_HandlerWritesPBKDF2(t *testing.T) {
	t.Parallel()
	if !inModuleMode(t, true) {
		return
	}
	ctx := context.Background()
	h, err := NewCryptsetupHandlerImpl(nil, nil)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	path, pass := blankImage(t), []byte("module-mode-passphrase")
	if err := h.Format(ctx, path, pass, &FormatOptions{PBKDFIterTime: 1}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	if err := h.AddKey(ctx, path, pass, []byte("module-mode-second"), nil); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	wantKDFs(t, path, map[string]string{"0": fips.KDFPBKDF2, "1": fips.KDFPBKDF2})
}

// TestModuleMode_ManagerWritesPBKDF2 covers the manager's three writers: the
// format, the TPM-sealed key and the recovery key.
func TestModuleMode_ManagerWritesPBKDF2(t *testing.T) {
	t.Parallel()
	if !inModuleMode(t, true) {
		return
	}
	m, part, path := imagePartition(t)
	part.Encryption.LUKS.PBKDF = ""
	part.Encryption.LUKS.Hash = ""
	if err := m.FormatVolume(context.Background(), part, []byte("module-mode-passphrase")); err != nil {
		t.Fatalf("FormatVolume: %v", err)
	}
	wantKDFs(t, path, map[string]string{"0": fips.KDFPBKDF2, "1": fips.KDFPBKDF2, "2": fips.KDFPBKDF2})
}

func TestModuleMode_ExplicitUnapprovedRefused(t *testing.T) {
	t.Parallel()
	if !inModuleMode(t, true) {
		return
	}
	ctx := context.Background()
	h, path, pass := newVolumeFile(t)
	blank := blankImage(t)
	m, part, managed := imagePartition(t)
	part.Encryption.LUKS.PBKDF = fips.KDFArgon2id

	for name, err := range map[string]error{
		"handler format":  h.Format(ctx, blank, pass, &FormatOptions{KDFType: fips.KDFArgon2id}),
		"handler add key": h.AddKey(ctx, path, pass, []byte("second"), &AddKeyOptions{KDFType: fips.KDFArgon2id}),
		"manager format":  m.FormatVolume(ctx, part, pass),
	} {
		var refused fips.ErrKDFNotApproved
		if !errors.As(err, &refused) || refused.KDF != fips.KDFArgon2id {
			t.Errorf("%s with argon2id = %v, want ErrKDFNotApproved", name, err)
		}
	}
	for name, err := range map[string]error{
		"handler format":  h.Format(ctx, blank, pass, &FormatOptions{HashAlgo: fips.HashSHA1}),
		"handler add key": h.AddKey(ctx, path, pass, []byte("second"), &AddKeyOptions{Hash: fips.HashSHA1}),
	} {
		var refused fips.ErrHashNotApproved
		if !errors.As(err, &refused) {
			t.Errorf("%s with sha1 = %v, want ErrHashNotApproved", name, err)
		}
	}

	// A refusal writes nothing.
	wantKDFs(t, path, map[string]string{"0": fips.KDFPBKDF2})
	for _, image := range []string{blank, managed} {
		if isLUKS, err := h.IsLUKS(ctx, image); err != nil || isLUKS {
			t.Errorf("IsLUKS after a refused format = %v, %v; want false, nil", isLUKS, err)
		}
	}
}

// TestModuleMode_Off_FollowsTheKernel: with the Go module out of FIPS mode the
// kernel of the host decides. Outside its FIPS mode go-luks2's argon2id default
// stays and the caller's values pass through; in it an unset KDF becomes PBKDF2
// and an explicit argon2id is refused.
func TestModuleMode_Off_FollowsTheKernel(t *testing.T) {
	t.Parallel()
	if !inModuleMode(t, false) {
		return
	}
	h, err := NewCryptsetupHandlerImpl(nil, nil)
	if err != nil {
		t.Fatalf("new handler: %v", err)
	}
	path := blankImage(t)
	if err := h.Format(context.Background(), path, []byte("module-mode-passphrase"), &FormatOptions{Argon2Memory: 64 << 10}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	if fips.IsEnabled() {
		wantKDFs(t, path, map[string]string{"0": fips.KDFPBKDF2})

		kdf, hash := "", ""
		if err := applyFIPSKeyslotPolicy(&kdf, &hash); err != nil || kdf != fips.KDFPBKDF2 || hash != fips.HashSHA256 {
			t.Errorf("add-key policy of unset values = %q/%q, %v; want %q/%q", kdf, hash, err, fips.KDFPBKDF2, fips.HashSHA256)
		}
		kdf, hash = fips.KDFArgon2id, ""
		var refused fips.ErrKDFNotApproved
		if err := applyFIPSKeyslotPolicy(&kdf, &hash); !errors.As(err, &refused) {
			t.Errorf("add-key policy(argon2id) = %v, want ErrKDFNotApproved", err)
		}
		return
	}
	wantKDFs(t, path, map[string]string{"0": fips.KDFArgon2id})

	// Checked without a device: an add-key with the default costs 1 GiB.
	for _, want := range []string{"", fips.KDFArgon2id} {
		kdf, hash := want, ""
		if err := applyFIPSKeyslotPolicy(&kdf, &hash); err != nil || kdf != want || hash != "" {
			t.Errorf("add-key policy(%q) = %q/%q, %v; want it unchanged", want, kdf, hash, err)
		}
	}
}
