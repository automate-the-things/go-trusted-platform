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

package iso

import (
	"os"
	"path/filepath"
	"testing"
)

// The tests of this file check how the disk usage of a tree and the free space of
// a file system are measured, and the check of the space an extraction needs.

func TestGetDiskUsageNotExists(t *testing.T) {
	tmpDir := t.TempDir()

	_, err := GetDiskUsage(filepath.Join(tmpDir, "nonexistent"))
	if err == nil {
		t.Error("GetDiskUsage() should fail when directory doesn't exist")
	}
}

func TestGetDiskUsageEmpty(t *testing.T) {
	tmpDir := t.TempDir()

	emptyDir := filepath.Join(tmpDir, "empty")
	if err := os.MkdirAll(emptyDir, 0755); err != nil {
		t.Fatalf("Failed to create directory: %v", err)
	}

	size, err := GetDiskUsage(emptyDir)
	if err != nil {
		t.Errorf("GetDiskUsage() error = %v", err)
	}
	if size != 0 {
		t.Errorf("GetDiskUsage() = %d, want 0", size)
	}
}

func TestGetDiskUsageWithFiles(t *testing.T) {
	tmpDir := t.TempDir()

	testDir := filepath.Join(tmpDir, "files")
	if err := os.MkdirAll(testDir, 0755); err != nil {
		t.Fatalf("Failed to create directory: %v", err)
	}

	// Create files with known sizes
	if err := os.WriteFile(filepath.Join(testDir, "file1.txt"), make([]byte, 100), 0644); err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(testDir, "file2.txt"), make([]byte, 200), 0644); err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	// Create subdirectory with file
	subDir := filepath.Join(testDir, "subdir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("Failed to create subdirectory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "file3.txt"), make([]byte, 300), 0644); err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	size, err := GetDiskUsage(testDir)
	if err != nil {
		t.Errorf("GetDiskUsage() error = %v", err)
	}
	if size != 600 {
		t.Errorf("GetDiskUsage() = %d, want 600", size)
	}
}

func TestGetAvailableSpaceValid(t *testing.T) {
	tmpDir := t.TempDir()

	space, err := GetAvailableSpace(tmpDir)
	if err != nil {
		t.Errorf("GetAvailableSpace() error = %v", err)
	}
	if space == 0 {
		t.Error("GetAvailableSpace() returned 0 for valid path")
	}
}

func TestGetAvailableSpaceNotExists(t *testing.T) {
	_, err := GetAvailableSpace("/nonexistent/path/that/does/not/exist")
	if err == nil {
		t.Error("GetAvailableSpace() should fail for non-existent path")
	}
}

func TestCheckDiskSpaceMissingISO(t *testing.T) {
	tmpDir := t.TempDir()

	err := CheckDiskSpace(filepath.Join(tmpDir, "nonexistent.iso"), tmpDir)
	if err == nil {
		t.Error("CheckDiskSpace() should fail when ISO is missing")
	}
}

func TestCheckDiskSpaceValid(t *testing.T) {
	tmpDir := t.TempDir()

	isoPath := filepath.Join(tmpDir, "small.iso")
	if err := os.WriteFile(isoPath, make([]byte, 1024), 0644); err != nil {
		t.Fatalf("Failed to create ISO file: %v", err)
	}

	err := CheckDiskSpace(isoPath, tmpDir)
	if err != nil {
		t.Errorf("CheckDiskSpace() error = %v", err)
	}
}
