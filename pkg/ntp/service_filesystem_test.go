package ntp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOSFileSystemLinkLifecycle(t *testing.T) {
	fs := osFileSystem{}
	dir := t.TempDir()
	staged := filepath.Join(dir, "v1.staged")
	version := filepath.Join(dir, "v1")
	current := filepath.Join(dir, "current")

	if err := fs.WriteFile(staged, []byte("pair"), certFileMode); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := fs.Rename(staged, version); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	if _, err := fs.ReadFile(staged); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadFile(staged) error = %v, want os.ErrNotExist after Rename", err)
	}
	if err := fs.Symlink("v1", current); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	target, err := fs.Readlink(current)
	if err != nil || target != "v1" {
		t.Fatalf("Readlink() = %q, %v, want v1", target, err)
	}
	if err := fs.Remove(current); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := fs.Readlink(current); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Readlink() after Remove error = %v, want os.ErrNotExist", err)
	}

	nested := filepath.Join(dir, "tree", "leaf")
	if err := fs.MkdirAll(nested, dirMode); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := fs.RemoveAll(filepath.Join(dir, "tree")); err != nil {
		t.Fatalf("RemoveAll() error = %v", err)
	}
	if _, err := os.Stat(nested); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat(nested) error = %v, want os.ErrNotExist after RemoveAll", err)
	}
}

func TestOSFileSystemRejectsMissingPaths(t *testing.T) {
	fs := osFileSystem{}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")

	if err := fs.Rename(missing, filepath.Join(dir, "other")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rename() error = %v, want os.ErrNotExist", err)
	}
	if err := fs.Symlink("v1", filepath.Join(missing, "current")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Symlink() error = %v, want os.ErrNotExist", err)
	}
	if _, err := fs.Readlink(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Readlink() error = %v, want os.ErrNotExist", err)
	}
	if err := fs.Remove(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Remove() error = %v, want os.ErrNotExist", err)
	}
	if err := fs.WriteFile(filepath.Join(missing, "file"), []byte("x"), configFileMode); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteFile() into a missing directory error = %v, want os.ErrNotExist", err)
	}
}
