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

package bootonce

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ubootNode is a boot partition as the installer leaves it, and its means.
func ubootNode(t *testing.T) (*UBoot, string) {
	t.Helper()
	partition := t.TempDir()
	if err := CreateUBootCountFile(partition); err != nil {
		t.Fatal(err)
	}
	u, err := NewUBoot(UBootConfig{BootPartition: partition})
	if err != nil {
		t.Fatal(err)
	}
	return u, filepath.Join(partition, UBootCountFile)
}

func countFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func wantCountFile(t *testing.T, path string, want ...byte) {
	t.Helper()
	if got := countFile(t, path); !bytes.Equal(got, want) {
		t.Errorf("the boot count file is % x, want % x", got, want)
	}
}

func wantStartedOnce(t *testing.T, u *UBoot, want bool) {
	t.Helper()
	if got, err := u.StartedOnce(); err != nil || got != want {
		t.Errorf("StartedOnce = %v, %v; want %v", got, err, want)
	}
}

// ubootStart does to the file what bootcount_load and bootcount_store of
// U-Boot's drivers/bootcount/bootcount_fs.c do at a start, and reports whether
// the boot command starts the staged image.
func ubootStart(t *testing.T, path string) bool {
	t.Helper()
	count, upgrade := byte(0), byte(1)
	if c, err := os.ReadFile(path); err == nil && len(c) >= 4 && c[0] == 0xbd && c[1] == 1 {
		count, upgrade = c[2], c[3]
	}
	if upgrade == 0 {
		return false
	}
	content := []byte{0xbd, 1, count + 1, upgrade}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(content, []byte{0xbd, 1, 1, 2})
}

func TestUBoot_BootCountFileFormat(t *testing.T) {
	u, path := ubootNode(t)
	wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)

	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x02)
	wantStartedOnce(t, u, false)
}

func TestUBoot_DisarmClearsUpgradeAvailable(t *testing.T) {
	u, path := ubootNode(t)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	if !ubootStart(t, path) {
		t.Fatal("the armed start is not the staged image")
	}
	wantStartedOnce(t, u, true)

	for range 2 {
		if err := u.Disarm(); err != nil {
			t.Fatal(err)
		}
		wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)
		wantStartedOnce(t, u, false)
	}
	if ubootStart(t, path) {
		t.Error("a start after Disarm is the staged image")
	}
	wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)
}

func TestUBoot_ArmsOneStart(t *testing.T) {
	u, path := ubootNode(t)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	if !ubootStart(t, path) {
		t.Fatal("the first start after Arm is not the staged image")
	}
	for range 3 {
		if ubootStart(t, path) {
			t.Fatal("a later start is the staged image")
		}
		wantStartedOnce(t, u, false)
	}

	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	if !ubootStart(t, path) {
		t.Error("the first start after a second Arm is not the staged image")
	}
}

// U-Boot answers a missing or damaged file with one of its own, which must not
// look armed.
func TestUBoot_DamagedFileIsNotArmed(t *testing.T) {
	for name, content := range map[string][]byte{
		"empty":           {},
		"short":           {0xbd, 0x01},
		"another magic":   {0x00, 0x01, 0x00, 0x02},
		"another version": {0xbd, 0x02, 0x00, 0x02},
	} {
		t.Run(name, func(t *testing.T) {
			u, path := ubootNode(t)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			wantStartedOnce(t, u, false)
			if ubootStart(t, path) {
				t.Error("the start is the staged image")
			}
			wantStartedOnce(t, u, false)
			if err := u.Disarm(); err != nil {
				t.Fatal(err)
			}
			wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)
		})
	}

	t.Run("too long", func(t *testing.T) {
		u, path := ubootNode(t)
		if err := os.WriteFile(path, []byte("something else"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := u.Arm(); err != nil {
			t.Fatal(err)
		}
		wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x02)
	})

	t.Run("missing", func(t *testing.T) {
		u, path := ubootNode(t)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		wantStartedOnce(t, u, false)
		if ubootStart(t, path) {
			t.Error("the start is the staged image")
		}
	})
}

func TestUBoot_FailedArmLeavesNothingArmed(t *testing.T) {
	t.Run("the write fails after it reached the file", func(t *testing.T) {
		u, path := ubootNode(t)
		u.write = func(path string, content []byte) error {
			if err := writeInPlace(path, content); err != nil {
				return err
			}
			if content[3] != upgradeNone {
				return errTest
			}
			return nil
		}
		err := u.Arm()
		var fileErr *FileError
		if !errors.Is(err, errTest) || !errors.As(err, &fileErr) || !strings.Contains(err.Error(), UBootCountFile) {
			t.Errorf("Arm = %v, want a FileError for the file", err)
		}
		wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)
	})

	t.Run("the file is not as written", func(t *testing.T) {
		u, path := ubootNode(t)
		u.write = func(path string, content []byte) error {
			if content[3] != upgradeNone {
				content = []byte{0xbd, 0x01, 0x00, 0x01}
			}
			return writeInPlace(path, content)
		}
		if err := u.Arm(); !errors.Is(err, errNotAsWritten) {
			t.Errorf("Arm = %v, want %v", err, errNotAsWritten)
		}
		wantCountFile(t, path, 0xbd, 0x01, 0x00, 0x00)
	})

	t.Run("the partition is gone", func(t *testing.T) {
		u, path := ubootNode(t)
		if err := os.RemoveAll(filepath.Dir(path)); err != nil {
			t.Fatal(err)
		}
		if err := u.Arm(); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Arm = %v, want %v", err, os.ErrNotExist)
		}
	})
}

func TestNewUBoot_Refuses(t *testing.T) {
	uboot := func(partition string) Means {
		return func() (Firmware, error) {
			u, err := NewUBoot(UBootConfig{BootPartition: partition})
			if err != nil {
				return nil, err
			}
			return u, nil
		}
	}

	if _, err := Select(uboot(t.TempDir())); !errors.Is(err, ErrBootOnceUnsupported) {
		t.Errorf("without the file: %v, want %v", err, ErrBootOnceUnsupported)
	}
	if _, err := Select(uboot("")); !errors.Is(err, errNoBootPartition) {
		t.Errorf("without a partition: %v, want %v", err, errNoBootPartition)
	}

	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, UBootCountFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Select(uboot(directory)); !errors.Is(err, errNotRegular) {
		t.Errorf("a directory in its place: %v, want %v", err, errNotRegular)
	}
	if err := (&UBoot{path: filepath.Join(directory, UBootCountFile), write: writeInPlace}).Disarm(); err == nil {
		t.Error("Disarm of a directory succeeded")
	}

	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CreateUBootCountFile(blocked); err == nil {
		t.Error("CreateUBootCountFile on a file succeeded")
	}
}

// A file that cannot be looked at is an error, not a node without the means and
// not a start that was not the staged one.
func TestUBoot_UnreadableFileIsAnError(t *testing.T) {
	var fileErr *FileError

	notADirectory := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADirectory, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := NewUBoot(UBootConfig{BootPartition: notADirectory})
	if !errors.As(err, &fileErr) || errors.Is(err, ErrBootOnceUnsupported) {
		t.Errorf("NewUBoot = %v, want a FileError", err)
	}

	u, path := ubootNode(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o750); err != nil {
		t.Fatal(err)
	}
	if started, err := u.StartedOnce(); started || !errors.As(err, &fileErr) {
		t.Errorf("StartedOnce = %v, %v; want a FileError", started, err)
	}
}

// The names, the armed content and the limit of one start are compiled into
// U-Boot.
func TestUBoot_FirmwareConfigurationAgrees(t *testing.T) {
	config, err := os.ReadFile("../../build/docker/uboot-builder/configs/common-efi.config")
	if err != nil {
		t.Fatal(err)
	}
	armed := bootCount(1, upgradeArmed)
	for _, want := range []string{
		`CONFIG_SYS_BOOTCOUNT_FS_NAME="` + UBootCountFile + `"`,
		"CONFIG_BOOTCOUNT_BOOTLIMIT=1\n",
		"${kernel_addr_r} " + UBootCountFile + " 4 ",
		"${kernel_addr_r} " + UBootImage + " ",
		fmt.Sprintf("== 0x%02x%02x%02x%02x;", armed[3], armed[2], armed[1], armed[0]),
	} {
		if !strings.Contains(string(config), want) {
			t.Errorf("the U-Boot configuration does not contain %q", want)
		}
	}
}
