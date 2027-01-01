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
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// UBootImage is where U-Boot looks for the staged image, from the root of
	// the boot partition. The path is compiled into U-Boot
	// (build/docker/uboot-builder/configs/common-efi.config).
	UBootImage = "EFI/Linux/trusted-platform-next.efi"
	// UBootCountFile is U-Boot's boot count file, from the root of the boot
	// partition. The path is compiled into U-Boot in the same way.
	UBootCountFile = "EFI/TRUSTED_PLATFORM/bootcount"
)

// The boot count file is the struct bootcount_file of U-Boot v2026.07,
// drivers/bootcount/bootcount_fs.c: four bytes, which are the magic, the
// version, the count and upgrade_available.
//
// U-Boot adds one to the count at each start and writes the file, but only
// while upgrade_available is not zero. It writes the value of upgrade_available
// back as it read it. For a file that is missing, short or damaged it takes 1,
// and writes a new file with it. So 1 does not say that anybody armed a start,
// and this package arms with 2.
const (
	bootCountMagic   = 0xbd
	bootCountVersion = 1

	upgradeNone  = 0
	upgradeArmed = 2
)

var (
	errNoBootPartition = errors.New("bootonce: no boot partition")
	errNotRegular      = errors.New("bootonce: not a regular file")
	errNotAsWritten    = errors.New("bootonce: not what was written")
)

// FileError reports a boot count file that could not be read or written.
type FileError struct {
	Op    string
	Path  string
	Cause error
}

// Error implements the error interface.
func (e *FileError) Error() string {
	return "bootonce: " + e.Op + " " + e.Path + ": " + e.Cause.Error()
}

// Unwrap returns the cause.
func (e *FileError) Unwrap() error { return e.Cause }

// UBootConfig names the boot partition to the U-Boot means.
type UBootConfig struct {
	// BootPartition is the directory the first partition is mounted on.
	BootPartition string
}

// UBoot starts the staged image through U-Boot's boot count file. The boot
// command of this repository's U-Boot starts UBootImage only when the file says
// armed and the count is 1, which it is at the first start after Arm. At any
// other start U-Boot starts the default image.
//
// U-Boot also offers EFI variables, but it does not keep a BootNext that Linux
// writes. On a U-Boot board Select must therefore be given this means before
// the UEFI one.
type UBoot struct {
	path string
	// write replaces the content of the file.
	write func(path string, content []byte) error
}

var _ Firmware = (*UBoot)(nil)

// NewUBoot returns the U-Boot means. A node without the boot count file is
// refused with ErrBootOnceUnsupported.
func NewUBoot(config UBootConfig) (*UBoot, error) {
	if config.BootPartition == "" {
		return nil, errNoBootPartition
	}
	path := filepath.Join(config.BootPartition, UBootCountFile)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrBootOnceUnsupported
	}
	if err != nil {
		return nil, &FileError{Op: "find", Path: path, Cause: err}
	}
	if !info.Mode().IsRegular() {
		return nil, &FileError{Op: "find", Path: path, Cause: errNotRegular}
	}
	return &UBoot{path: path, write: writeInPlace}, nil
}

// CreateUBootCountFile writes the boot count file of a new installation, with
// nothing armed. It replaces a file that is there. bootPartition is the
// directory the first partition is mounted on.
func CreateUBootCountFile(bootPartition string) error {
	path := filepath.Join(bootPartition, UBootCountFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return &FileError{Op: "create the directory of", Path: path, Cause: err}
	}
	return (&UBoot{path: path, write: writeInPlace}).Disarm()
}

// Arm writes the file with a count of zero and reads it back.
func (u *UBoot) Arm() error {
	if err := u.writeKept(bootCount(0, upgradeArmed)); err != nil {
		return errors.Join(err, u.Disarm())
	}
	return nil
}

// Disarm writes the file with nothing armed. It also repairs a file that is
// missing or damaged.
func (u *UBoot) Disarm() error {
	return u.writeKept(bootCount(0, upgradeNone))
}

// StartedOnce reports whether U-Boot counted this start as the first one after
// Arm, which is the start its boot command gives to the staged image. A default
// start after a failed staged one has a count of 2 or more.
func (u *UBoot) StartedOnce() (bool, error) {
	content, err := os.ReadFile(u.path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, &FileError{Op: "read", Path: u.path, Cause: err}
	}
	return bytes.Equal(content, bootCount(1, upgradeArmed)), nil
}

// writeKept writes the file and checks that it reads back as written.
func (u *UBoot) writeKept(content []byte) error {
	if err := u.write(u.path, content); err != nil {
		return &FileError{Op: "write", Path: u.path, Cause: err}
	}
	kept, err := os.ReadFile(u.path)
	if err != nil {
		return &FileError{Op: "read", Path: u.path, Cause: err}
	}
	if !bytes.Equal(kept, content) {
		return &FileError{Op: "write", Path: u.path, Cause: errNotAsWritten}
	}
	return nil
}

// bootCount is the content of a boot count file.
func bootCount(count, upgradeAvailable byte) []byte {
	return []byte{bootCountMagic, bootCountVersion, count, upgradeAvailable}
}

// writeInPlace overwrites the file and waits until the disk has it. The content
// is part of one sector and the file is not emptied first, so a cut leaves the
// old content or the new. A file that did not exist, or was short, can be left
// short, which U-Boot reads as nothing armed. A rename is no better here: FAT
// has no atomic one.
func writeInPlace(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644) // #nosec G302 G304 -- no secret, and FAT keeps no mode; the caller names the partition
	if err != nil {
		return err
	}
	_, err = file.WriteAt(content, 0)
	if err == nil {
		err = file.Truncate(int64(len(content)))
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
