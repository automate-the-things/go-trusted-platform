package uefi

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

// TestCov964_ReadEfivarBoolFile covers the missing-variable and unreadable
// variable branches against an efivarfs-layout directory.
func TestCov964_ReadEfivarBoolFile(t *testing.T) {
	dir := t.TempDir()

	got, err := readEfivarBoolFile(filepath.Join(dir, efivarFileName("SetupMode", EFIGlobalVariable)))
	if err != nil {
		t.Fatalf("missing variable: unexpected error %v", err)
	}
	if got {
		t.Fatal("missing variable must read as false")
	}

	// A directory where the variable file belongs cannot be read.
	if _, err := readEfivarBoolFile(dir); err == nil {
		t.Fatal("reading a directory as a variable must fail")
	}
}

// TestCov964_WriteAuthenticatedVarFileFailure checks a write to a target that
// cannot be created returns ErrEnrollWrite naming the variable and its cause.
func TestCov964_WriteAuthenticatedVarFileFailure(t *testing.T) {
	name := efivarFileName("db", EFIImageSecurityDatabase)
	path := filepath.Join(t.TempDir(), "missing-dir", name)

	err := writeAuthenticatedVarFile(path, []byte{0x07, 0, 0, 0})
	var enrollErr *ErrEnrollWrite
	if !errors.As(err, &enrollErr) {
		t.Fatalf("err = %v, want *ErrEnrollWrite", err)
	}
	if enrollErr.Var != name {
		t.Fatalf("Var = %q, want %q", enrollErr.Var, name)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cause = %v, want fs.ErrNotExist", enrollErr.Cause)
	}
}
