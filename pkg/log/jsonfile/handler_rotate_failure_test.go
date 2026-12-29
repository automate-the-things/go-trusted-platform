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

package jsonfile

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// infoRecord is one record at the info level.
func infoRecord(msg string) slog.Record {
	return slog.NewRecord(time.Now(), slog.LevelInfo, msg, 0)
}

// A rotation that cannot rename the active file reports the failure, but the
// record that caused it and every later record are still logged.
func TestHandler_RecordsAreWrittenAfterRotateFails(t *testing.T) {
	h, dir := newTestHandler(t, Options{MaxSize: 150})
	active := filepath.Join(dir, "test.jsonl")
	ctx := context.Background()
	if err := h.Handle(ctx, infoRecord("first")); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	lines, unsubscribe := h.Subscribe()
	defer unsubscribe()
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}

	large := strings.Repeat("x", 200)
	err := h.Handle(ctx, infoRecord(large))
	var ioErr ErrIO
	if !errors.As(err, &ioErr) || ioErr.Op != "rotate" {
		t.Fatalf("err = %v, want ErrIO rotate", err)
	}
	if got := readEntries(t, active); len(got) != 1 || got[0]["msg"] != large {
		t.Fatalf("active file = %v, want the record that caused the rotation", got)
	}
	select {
	case line := <-lines:
		if !strings.Contains(string(line), large) {
			t.Fatalf("subscriber got %q, want the record that caused the rotation", line)
		}
	default:
		t.Fatal("the subscriber did not get the record that caused the rotation")
	}

	if err := h.Handle(ctx, infoRecord("after")); err != nil {
		t.Fatalf("Handle after the failed rotation: %v", err)
	}
	if got := readEntries(t, active); len(got) != 1 || got[0]["msg"] != "after" {
		t.Fatalf("active file = %v, want the later record", got)
	}
}

// While the log directory is gone a record cannot be written; once it is back
// the next record is.
func TestHandler_ReopensOnceTheDirectoryIsBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	h, _ := newTestHandler(t, Options{Dir: dir, MaxSize: 150})
	ctx := context.Background()
	if err := h.Handle(ctx, infoRecord("first")); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}

	var ioErr ErrIO
	if err := h.Handle(ctx, infoRecord(strings.Repeat("x", 200))); !errors.As(err, &ioErr) || ioErr.Op != "rotate" {
		t.Fatalf("err = %v, want ErrIO rotate", err)
	}
	if err := h.Handle(ctx, infoRecord("lost")); !errors.As(err, &ioErr) || ioErr.Op != "open" {
		t.Fatalf("err = %v, want ErrIO open", err)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(ctx, infoRecord("back")); err != nil {
		t.Fatalf("Handle with the directory back: %v", err)
	}
	if got := readEntries(t, filepath.Join(dir, "test.jsonl")); len(got) != 1 || got[0]["msg"] != "back" {
		t.Fatalf("active file = %v, want the record logged after the directory came back", got)
	}
}
