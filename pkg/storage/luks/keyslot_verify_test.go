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
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	goluks "github.com/jeremyhahn/go-luks2/pkg/luks2"
)

const (
	slotTestPassA = "slot-zero-pass"
	slotTestPassB = "slot-one-pass!"
)

// newSlotTestImage formats a sparse LUKS2 image whose keyslot 0 opens with
// slotTestPassA and keyslot 1 with slotTestPassB (cheap PBKDF2 keyslots).
func newSlotTestImage(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "volume.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create image: %v", err)
	}
	if err := f.Truncate(32 << 20); err != nil {
		f.Close()
		t.Fatalf("truncate image: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close image: %v", err)
	}
	if err := goluks.Format(goluks.FormatOptions{
		Device:        path,
		Passphrase:    []byte(slotTestPassA),
		KDFType:       "pbkdf2",
		PBKDFIterTime: 1,
	}); err != nil {
		t.Fatalf("format image: %v", err)
	}
	one := 1
	if err := goluks.AddKey(path, []byte(slotTestPassA), []byte(slotTestPassB), &goluks.AddKeyOptions{
		Keyslot:       &one,
		KDFType:       "pbkdf2",
		PBKDFIterTime: 1,
	}); err != nil {
		t.Fatalf("add keyslot 1: %v", err)
	}
	return path
}

func TestTestKeySlot_OpensOnlyTheNamedKeyslot(t *testing.T) {
	device := newSlotTestImage(t)
	before, err := os.ReadFile(device)
	if err != nil {
		t.Fatalf("read image: %v", err)
	}

	if err := TestKeySlot(device, []byte(slotTestPassA), 0); err != nil {
		t.Fatalf("slot 0 with its own passphrase: %v", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassB), 1); err != nil {
		t.Fatalf("slot 1 with its own passphrase: %v", err)
	}
	// Each passphrase opens the volume, but not the other slot.
	if err := goluks.TestKey(device, []byte(slotTestPassB)); err != nil {
		t.Fatalf("volume-wide TestKey with slot 1's passphrase: %v", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassB), 0); !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("slot 0 with slot 1's passphrase = %v, want ErrKeySlotRefused", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassA), 1); !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("slot 1 with slot 0's passphrase = %v, want ErrKeySlotRefused", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassA), 5); !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("inactive slot 5 = %v, want ErrKeySlotRefused", err)
	}

	after, err := os.ReadFile(device)
	if err != nil {
		t.Fatalf("re-read image: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("TestKeySlot modified the device")
	}
}

func TestTestKeySlot_SingleKeyslot(t *testing.T) {
	device := newSlotTestImage(t)
	if err := goluks.KillKeyslot(device, 1); err != nil {
		t.Fatalf("kill keyslot 1: %v", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassA), 0); err != nil {
		t.Fatalf("only keyslot 0: %v", err)
	}
	if err := TestKeySlot(device, []byte(slotTestPassA), 1); !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("killed keyslot 1 = %v, want ErrKeySlotRefused", err)
	}
}

// Open with a named keyslot refuses a passphrase valid only in another
// slot before any device-mapper mapping is attempted.
func TestCryptsetupHandlerOpen_RefusesAPassphraseOfAnotherKeyslot(t *testing.T) {
	device := newSlotTestImage(t)
	h, err := NewCryptsetupHandlerImpl(nil, nil)
	if err != nil {
		t.Fatalf("handler: %v", err)
	}
	ctx := context.Background()
	slot := 0
	err = h.Open(ctx, device, "luks-slot-test", []byte(slotTestPassB), &OpenOptions{KeySlot: &slot})
	if !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("Open slot 0 with slot 1's passphrase = %v, want ErrKeySlotRefused", err)
	}
	if err := h.TestKey(ctx, device, []byte(slotTestPassB), &slot); !errors.Is(err, ErrKeySlotRefused) {
		t.Fatalf("TestKey slot 0 with slot 1's passphrase = %v, want ErrKeySlotRefused", err)
	}
	if err := h.TestKey(ctx, device, []byte(slotTestPassA), &slot); err != nil {
		t.Fatalf("TestKey slot 0 with its passphrase: %v", err)
	}
}
