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

package installer

// Run by the PR's unit-test job: make test-pkg PKG=./pkg/installer/ (no build tag).

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tempEntries lists the leftover temporary records a write staged in dir.
func tempEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var tmps []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tpmpolicy.tmp-") {
			tmps = append(tmps, e.Name())
		}
	}
	return tmps
}

// "rewrite the `.tpmpolicy` binding record atomically": a second write
// replaces the first whole, with owner-only permissions and no temporary file
// left behind; the read returns the bytes unparsed.
func TestTPMPolicyRecord_AtomicRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TPMPolicyRecordName)

	if _, err := ReadTPMPolicyRecord(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read before any write: err = %v, want os.ErrNotExist", err)
	}

	first := []byte("record epoch 1, branches current and next")
	if err := WriteTPMPolicyRecord(path, first); err != nil {
		t.Fatalf("first write: %v", err)
	}
	got, err := ReadTPMPolicyRecord(path)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("read after first write = %q, %v; want %q", got, err, first)
	}

	// Shorter than the first, so an in-place overwrite would leave a tail.
	second := []byte{0x02, 0x00, 0xff}
	if err := WriteTPMPolicyRecord(path, second); err != nil {
		t.Fatalf("second write: %v", err)
	}
	got, err = ReadTPMPolicyRecord(path)
	if err != nil || !bytes.Equal(got, second) {
		t.Fatalf("read after rewrite = %x, %v; want %x", got, err, second)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("record mode = %v, want 0600", perm)
	}
	if tmps := tempEntries(t, dir); len(tmps) != 0 {
		t.Errorf("temporary files left after a successful write: %v", tmps)
	}
}

// A write that stops after the temporary file is durable but before the
// rename, the window a crash or power loss hits, leaves the previous record
// byte-for-byte in place and no temporary file; the next write succeeds.
func TestTPMPolicyRecord_CrashLeavesOldRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TPMPolicyRecordName)
	old := []byte("record epoch 1")
	if err := WriteTPMPolicyRecord(path, old); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	crash := errors.New("power lost before rename")
	var staged []byte
	tpmPolicyRecordRename = func(from, to string) error {
		staged, _ = os.ReadFile(from)
		return crash
	}
	t.Cleanup(func() { tpmPolicyRecordRename = os.Rename })

	next := []byte("record epoch 2")
	err := WriteTPMPolicyRecord(path, next)
	if !errors.Is(err, crash) {
		t.Fatalf("interrupted write: err = %v, want the rename failure", err)
	}
	var ie *InstallerError
	if !errors.As(err, &ie) || ie.Type != ErrorTypeTPM {
		t.Errorf("interrupted write: err = %T %v, want an ErrorTypeTPM InstallerError", err, err)
	}
	if !bytes.Equal(staged, next) {
		t.Errorf("temporary file held %q at the rename, want the whole new record %q", staged, next)
	}

	got, err := ReadTPMPolicyRecord(path)
	if err != nil || !bytes.Equal(got, old) {
		t.Fatalf("record after interrupted write = %q, %v; want the old record %q", got, err, old)
	}
	if tmps := tempEntries(t, dir); len(tmps) != 0 {
		t.Errorf("temporary files left after an interrupted write: %v", tmps)
	}

	// A temporary file a dead process left behind changes nothing.
	if err := os.WriteFile(filepath.Join(dir, ".tpmpolicy.tmp-dead"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("plant stray temp: %v", err)
	}
	tpmPolicyRecordRename = os.Rename
	if err := WriteTPMPolicyRecord(path, next); err != nil {
		t.Fatalf("write after the interruption: %v", err)
	}
	got, err = ReadTPMPolicyRecord(path)
	if err != nil || !bytes.Equal(got, next) {
		t.Fatalf("record after the retry = %q, %v; want %q", got, err, next)
	}
}

// An empty record or path is refused before anything on disk changes.
func TestTPMPolicyRecord_RefusesEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TPMPolicyRecordName)
	old := []byte("record epoch 1")
	if err := WriteTPMPolicyRecord(path, old); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	for name, record := range map[string][]byte{"nil": nil, "empty": {}} {
		if err := WriteTPMPolicyRecord(path, record); err == nil {
			t.Errorf("%s record: write succeeded, want a refusal", name)
		}
	}
	if err := WriteTPMPolicyRecord("", old); err == nil {
		t.Error("empty path: write succeeded, want a refusal")
	}
	if _, err := ReadTPMPolicyRecord(""); err == nil {
		t.Error("empty path: read succeeded, want a refusal")
	}

	got, err := ReadTPMPolicyRecord(path)
	if err != nil || !bytes.Equal(got, old) {
		t.Fatalf("record after refused writes = %q, %v; want %q", got, err, old)
	}
	if tmps := tempEntries(t, dir); len(tmps) != 0 {
		t.Errorf("temporary files left after refused writes: %v", tmps)
	}
}

// A directory that does not exist is a write error, not a panic, and creates
// nothing.
func TestTPMPolicyRecord_MissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", TPMPolicyRecordName)
	if err := WriteTPMPolicyRecord(path, []byte("x")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("write into a missing directory: err = %v, want os.ErrNotExist", err)
	}
}
