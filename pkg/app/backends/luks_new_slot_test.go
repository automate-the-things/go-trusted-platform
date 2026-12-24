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

package backends

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

var errKeyslotRead = errors.New("header read failed")

// flakyKeyslotList fails the first failures calls, then reads the device.
func flakyKeyslotList(failures int) func(string) ([]luks2.KeyslotInfo, error) {
	return func(device string) ([]luks2.KeyslotInfo, error) {
		if failures > 0 {
			failures--
			return nil, errKeyslotRead
		}
		return luks2.ListKeyslots(device)
	}
}

// One failed read after the key was added must not strand the keyslot.
func TestDetectNewSlot_OneFailedReadStillFindsTheSlot(t *testing.T) {
	device := newLUKSImage(t)
	before, err := luks2.ListKeyslots(device)
	if err != nil {
		t.Fatalf("list keyslots: %v", err)
	}
	want := addTestKeyslot(t, device, "tpm-sealed-pass")

	got, err := detectNewSlotWith(flakyKeyslotList(1), device, before)
	if err != nil {
		t.Fatalf("detectNewSlotWith: %v", err)
	}
	if got != want {
		t.Fatalf("detectNewSlotWith = %d, want %d", got, want)
	}
}

func TestDetectNewSlot_LostSlotIsReported(t *testing.T) {
	_, err := detectNewSlotWith(flakyKeyslotList(2), "unread", nil)
	if !errors.Is(err, errKeyslotRead) {
		t.Fatalf("error = %v, want the read failure", err)
	}
	if !strings.Contains(err.Error(), "still on the volume") {
		t.Fatalf("error %q does not say the keyslot is still on the volume", err)
	}
}

// The enrollments call detectNewSlot, so it must carry the same report.
func TestDetectNewSlot_ReportsTheLostSlotOfAnUnreadableHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.img")
	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := detectNewSlot(path, nil); err == nil || !strings.Contains(err.Error(), "still on the volume") {
		t.Fatalf("error = %v, want a report that the keyslot is still on the volume", err)
	}
}
