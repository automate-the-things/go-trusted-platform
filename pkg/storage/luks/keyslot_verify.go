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

package luks

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	goluks "github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// ErrKeySlotRefused is returned when a passphrase does not open the keyslot
// a caller named, even if it opens another keyslot of the volume.
var ErrKeySlotRefused = errors.New("luks: the passphrase does not open the named keyslot")

// TestKeySlot reports whether password opens keyslot slot of the LUKS2
// volume at devicePath. A passphrase that opens only a different keyslot is
// refused with ErrKeySlotRefused.
//
// go-luks2 v0.2.0-alpha unlocks volume-wide (every keyslot is tried), so the
// named slot is checked on a scratch copy of the header and keyslot areas in
// which every other keyslot's key material is zeroed: only the named slot
// can verify there. The device itself is only read. When the named slot is
// the volume's only luks2 keyslot, a volume-wide unlock can only succeed
// through it, so no copy is made.
func TestKeySlot(devicePath string, password []byte, slot int) error {
	_, metadata, err := goluks.ReadHeader(devicePath)
	if err != nil {
		return fmt.Errorf("luks: reading the header of %s: %w", devicePath, err)
	}
	id := strconv.Itoa(slot)
	named, ok := metadata.Keyslots[id]
	if !ok || named == nil || named.Type != "luks2" || named.Area == nil {
		return fmt.Errorf("%w: keyslot %d is not an active luks2 keyslot of %s", ErrKeySlotRefused, slot, devicePath)
	}

	// The end of the last keyslot area bounds what the copy needs; the other
	// keyslots' areas are what gets zeroed.
	var end int64
	var others [][2]int64
	for kid, ks := range metadata.Keyslots {
		if ks == nil || ks.Area == nil {
			continue
		}
		off, size, err := keyslotArea(ks.Area)
		if err != nil {
			return fmt.Errorf("luks: keyslot %s of %s: %w", kid, devicePath, err)
		}
		if off+size > end {
			end = off + size
		}
		if kid != id && ks.Type == "luks2" {
			others = append(others, [2]int64{off, size})
		}
	}
	if len(others) == 0 {
		return nil
	}

	scratch, err := copyKeyslotAreas(devicePath, end, others)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(scratch) }()

	if err := goluks.TestKey(scratch, password); err != nil {
		return fmt.Errorf("%w: keyslot %d of %s: %v", ErrKeySlotRefused, slot, devicePath, err)
	}
	return nil
}

// keyslotArea parses a keyslot area's byte offset and size.
func keyslotArea(area *goluks.KeyslotArea) (int64, int64, error) {
	off, err := strconv.ParseInt(area.Offset, 10, 64)
	if err != nil || off < 0 {
		return 0, 0, fmt.Errorf("invalid area offset %q", area.Offset)
	}
	size, err := strconv.ParseInt(area.Size, 10, 64)
	if err != nil || size < 0 {
		return 0, 0, fmt.Errorf("invalid area size %q", area.Size)
	}
	return off, size, nil
}

// copyKeyslotAreas copies the first end bytes of devicePath (both headers
// and every keyslot area) into a sparse scratch file of the device's size,
// zeroes each area in zero, and returns the scratch path.
func copyKeyslotAreas(devicePath string, end int64, zero [][2]int64) (path string, err error) {
	src, err := os.Open(devicePath)
	if err != nil {
		return "", fmt.Errorf("luks: opening %s: %w", devicePath, err)
	}
	defer func() { _ = src.Close() }()
	devSize, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return "", fmt.Errorf("luks: sizing %s: %w", devicePath, err)
	}
	if end > devSize {
		return "", fmt.Errorf("luks: keyslot areas of %s end past the device", devicePath)
	}

	dst, err := os.CreateTemp("", "luks-keyslot-*.img")
	if err != nil {
		return "", fmt.Errorf("luks: creating the keyslot scratch copy: %w", err)
	}
	path = dst.Name()
	defer func() {
		if cerr := dst.Close(); err == nil && cerr != nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
			path = ""
		}
	}()

	if _, err = io.Copy(dst, io.NewSectionReader(src, 0, end)); err != nil {
		return path, fmt.Errorf("luks: copying the header of %s: %w", devicePath, err)
	}
	for _, a := range zero {
		if _, err = dst.WriteAt(make([]byte, a[1]), a[0]); err != nil {
			return path, fmt.Errorf("luks: zeroing a keyslot area: %w", err)
		}
	}
	if err = dst.Truncate(devSize); err != nil {
		return path, fmt.Errorf("luks: sizing the keyslot scratch copy: %w", err)
	}
	return path, nil
}
