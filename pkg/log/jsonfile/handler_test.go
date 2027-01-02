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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func newTestHandler(t *testing.T, opts Options) (*Handler, string) {
	t.Helper()
	dir := t.TempDir()
	if opts.Dir == "" {
		opts.Dir = dir
	}
	if opts.Service == "" {
		opts.Service = "test"
	}
	h, err := NewHandler(opts)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, opts.Dir
}

func TestNewHandler_InvalidConfig(t *testing.T) {
	if _, err := NewHandler(Options{Service: "x"}); err == nil {
		t.Fatal("expected error when Dir is empty")
	}
	if _, err := NewHandler(Options{Dir: t.TempDir()}); err == nil {
		t.Fatal("expected error when Service is empty")
	}
}

func TestHandler_WritesJSONLines(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "ca"})
	l := slog.New(h)
	l.Info("issued certificate", "serial", "AB12", "duration_ms", 42)

	data, err := os.ReadFile(filepath.Join(dir, "ca.jsonl"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	var got Entry
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("unmarshal: %v\nline: %s", err, lines[0])
	}
	if got.Service != "ca" {
		t.Errorf("Service = %q, want ca", got.Service)
	}
	if got.Level != "INFO" {
		t.Errorf("Level = %q, want INFO", got.Level)
	}
	if got.Msg != "issued certificate" {
		t.Errorf("Msg = %q", got.Msg)
	}
	if v, _ := got.Attrs["serial"].(string); v != "AB12" {
		t.Errorf("attrs.serial = %v, want AB12", got.Attrs["serial"])
	}
	if v, _ := got.Attrs["duration_ms"].(float64); v != 42 {
		t.Errorf("attrs.duration_ms = %v, want 42", got.Attrs["duration_ms"])
	}
}

func TestHandler_Subscribe_GetsLiveLines(t *testing.T) {
	h, _ := newTestHandler(t, Options{Service: "live"})
	ch, unsub := h.Subscribe()
	defer unsub()

	l := slog.New(h)
	go func() {
		l.Info("hello")
		l.Warn("world", "k", "v")
	}()

	got := 0
	timeout := time.After(500 * time.Millisecond)
	for got < 2 {
		select {
		case line := <-ch:
			if len(line) == 0 {
				t.Fatal("got empty line")
			}
			got++
		case <-timeout:
			t.Fatalf("timed out after %d lines", got)
		}
	}
}

func TestHandler_Rotation(t *testing.T) {
	// MaxSize=1 forces rotation on every record. After three writes
	// we should see at least three files (one active + two rotated).
	h, dir := newTestHandler(t, Options{Service: "rot", MaxSize: 1})
	l := slog.New(h)
	l.Info("a")
	l.Info("b")
	l.Info("c")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected >=3 files, got %d", len(entries))
	}
}

func TestQuery_FiltersByLevelAndService(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "filter"})
	l := slog.New(h)
	l.Debug("low")
	l.Info("normal")
	l.Error("boom")

	got, err := Query(dir, Filter{MinLevel: "INFO"})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got.Entries) != 2 {
		t.Fatalf("expected 2 entries at INFO+, got %d", len(got.Entries))
	}

	got, err = Query(dir, Filter{Services: []string{"other"}})
	if err != nil {
		t.Fatalf("Query (other): %v", err)
	}
	if len(got.Entries) != 0 {
		t.Fatalf("expected 0 entries for unknown service, got %d", len(got.Entries))
	}

	got, err = Query(dir, Filter{Grep: "boom"})
	if err != nil {
		t.Fatalf("Query (grep): %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Msg != "boom" {
		t.Fatalf("grep result = %+v", got.Entries)
	}
}

// TestHandler_NamesPlatformLevels proves the platform's custom levels land
// on disk under names the level filter ranks. Written as slog's default
// "ERROR+12", a security record ranked as INFO and vanished from an
// ERROR-and-above view.
func TestHandler_NamesPlatformLevels(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "levels"})
	l := slog.New(h)
	ctx := context.Background()
	l.Log(ctx, slog.LevelWarn+1, "unregistered")
	l.Log(ctx, logging.LevelFatal, "fatal")
	l.Log(ctx, logging.LevelSecurity, "security_log")

	got, err := Query(dir, Filter{})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	want := map[string]string{
		"unregistered": "WARN+1",
		"fatal":        "FATAL",
		"security_log": "SECURITY",
	}
	if len(got.Entries) != len(want) {
		t.Fatalf("expected %d entries, got %d", len(want), len(got.Entries))
	}
	for _, e := range got.Entries {
		if e.Level != want[e.Msg] {
			t.Errorf("%s: Level = %q, want %q", e.Msg, e.Level, want[e.Msg])
		}
	}

	got, err = Query(dir, Filter{MinLevel: "ERROR"})
	if err != nil {
		t.Fatalf("Query (ERROR): %v", err)
	}
	if len(got.Entries) != 2 {
		t.Fatalf("expected fatal and security at ERROR+, got %+v", got.Entries)
	}

	got, err = Query(dir, Filter{MinLevel: "security"})
	if err != nil {
		t.Fatalf("Query (security): %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Msg != "security_log" {
		t.Fatalf("expected only the security record, got %+v", got.Entries)
	}
}

func TestLevelRank_OrdersSecurityAboveFatal(t *testing.T) {
	if levelRank("SECURITY") <= levelRank("FATAL") {
		t.Errorf("SECURITY must outrank FATAL so no level filter hides it")
	}
	if levelRank("ERROR+12") != levelRank("INFO") {
		t.Errorf("an unknown level must rank as INFO")
	}
}

func TestListServices(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewHandler(Options{Dir: dir, Service: "alpha"}); err != nil {
		t.Fatalf("alpha: %v", err)
	}
	hb, err := NewHandler(Options{Dir: dir, Service: "beta"})
	if err != nil {
		t.Fatalf("beta: %v", err)
	}
	defer hb.Close()
	// Force at least one write so the file actually appears.
	slog.New(hb).Info("hi")

	svcs, err := ListServices(dir)
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	want := map[string]bool{"alpha": true, "beta": true}
	for _, s := range svcs {
		delete(want, s)
	}
	if len(want) != 0 {
		t.Fatalf("missing services: %v (got %v)", want, svcs)
	}
}

func TestHandler_Enabled(t *testing.T) {
	h, _ := newTestHandler(t, Options{Service: "lvl", Level: slog.LevelWarn})
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("expected INFO to be disabled at WARN min level")
	}
	if !h.Enabled(context.Background(), slog.LevelError) {
		t.Error("expected ERROR to be enabled at WARN min level")
	}
}

func TestHandler_WithAttrs_Propagates(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "wa"})
	l := slog.New(h).With("tenant", "default")
	l.Info("first")

	data, _ := os.ReadFile(filepath.Join(dir, "wa.jsonl"))
	var e Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &e); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if e.Attrs["tenant"] != "default" {
		t.Errorf("attrs.tenant = %v, want default", e.Attrs["tenant"])
	}
}

// TestHandler_WritesTheTextOfErrorAttrs proves an error attribute reaches the
// file and the live subscribers as its message. encoding/json writes most
// error values as {}, which hides the cause of a failure.
func TestHandler_WritesTheTextOfErrorAttrs(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "errs"})
	ch, unsub := h.Subscribe()
	defer unsub()

	cause := errors.New("disk full")
	slog.New(h).With("base", cause).Warn("write failed",
		"error", fmt.Errorf("flush: %w", cause),
		"io", ErrIO{Op: "open", Path: "/x", Err: cause},
		slog.Group("g", slog.Any("error", cause)),
	)

	data, err := os.ReadFile(filepath.Join(dir, "errs.jsonl"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for name, line := range map[string][]byte{"file": data, "subscriber": <-ch} {
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("%s: unmarshal: %v\nline: %s", name, err, line)
		}
		want := map[string]string{
			"base":  "disk full",
			"error": "flush: disk full",
			"io":    ErrIO{Op: "open", Path: "/x", Err: cause}.Error(),
		}
		for key, text := range want {
			if e.Attrs[key] != text {
				t.Errorf("%s: attrs.%s = %v, want %q", name, key, e.Attrs[key], text)
			}
		}
		group, ok := e.Attrs["g"].(map[string]any)
		if !ok || group["g.error"] != "disk full" {
			t.Errorf("%s: attrs.g = %v, want g.error = %q", name, e.Attrs["g"], "disk full")
		}
	}
}

// ptrError reads its receiver, so Error panics on a nil *ptrError.
type ptrError struct{ msg string }

func (e *ptrError) Error() string { return e.msg }

// panicError always panics in Error.
type panicError struct{}

func (panicError) Error() string { panic("broken error") }

// TestHandler_ErrorAttrThatPanics proves an error attribute whose Error method
// panics does not take down the caller, and the record is still written.
func TestHandler_ErrorAttrThatPanics(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "errs"})

	var nilErr *ptrError
	slog.New(h).Warn("write failed", "nil", nilErr, "panic", panicError{}, "after", "kept")

	data, err := os.ReadFile(filepath.Join(dir, "errs.jsonl"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatalf("unmarshal: %v\nline: %s", err, data)
	}
	for key, want := range map[string]string{
		"nil":   "<nil>",
		"panic": "!PANIC: broken error",
		"after": "kept",
	} {
		if e.Attrs[key] != want {
			t.Errorf("attrs.%s = %v, want %q", key, e.Attrs[key], want)
		}
	}
}

// TestHandler_ErrorUnderReservedKey proves an error logged as "service" or
// "source" stays an attribute: the record keeps its own service and source, so
// a view filtered to that service still shows the failure.
func TestHandler_ErrorUnderReservedKey(t *testing.T) {
	cause := errors.New("disk full")
	for name, tc := range map[string]struct {
		with        []any
		wantService string
		wantSource  string
	}{
		"handler default": {wantService: "errs"},
		"set by With": {
			with:        []any{"service", "ca", "source", "ca.go:1"},
			wantService: "ca",
			wantSource:  "ca.go:1",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newTestHandler(t, Options{Service: "errs"})
			ch, unsub := h.Subscribe()
			defer unsub()

			slog.New(h).With(tc.with...).Error("write failed",
				slog.Any("service", cause), slog.Any("source", cause))

			data, err := os.ReadFile(filepath.Join(dir, "errs.jsonl"))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			for out, line := range map[string][]byte{"file": data, "subscriber": <-ch} {
				var e Entry
				if err := json.Unmarshal(line, &e); err != nil {
					t.Fatalf("%s: unmarshal: %v\nline: %s", out, err, line)
				}
				if e.Service != tc.wantService {
					t.Errorf("%s: Service = %q, want %q", out, e.Service, tc.wantService)
				}
				if e.Source != tc.wantSource {
					t.Errorf("%s: Source = %q, want %q", out, e.Source, tc.wantSource)
				}
				for _, key := range []string{"service", "source"} {
					if e.Attrs[key] != "disk full" {
						t.Errorf("%s: attrs.%s = %v, want %q", out, key, e.Attrs[key], "disk full")
					}
				}
			}
		})
	}
}

// readEntries decodes every JSON line of path into a generic map.
func readEntries(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestNewHandler_IOErrors(t *testing.T) {
	base := t.TempDir()
	plain := filepath.Join(base, "plain")
	writeFile(t, plain, "x", time.Now())

	blocked := filepath.Join(base, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "svc.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		dir  string
		op   string
	}{
		{"dir under a regular file", filepath.Join(plain, "sub"), "mkdir"},
		{"active path is a directory", blocked, "open"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHandler(Options{Dir: tc.dir, Service: "svc"})
			var ioErr ErrIO
			if !errors.As(err, &ioErr) {
				t.Fatalf("err = %v, want ErrIO", err)
			}
			if ioErr.Op != tc.op {
				t.Fatalf("Op = %q, want %q", ioErr.Op, tc.op)
			}
		})
	}
}

func TestHandler_WithGroup_PrefixesKeysAndForwardsToInner(t *testing.T) {
	var inner bytes.Buffer
	h, dir := newTestHandler(t, Options{Inner: slog.NewJSONHandler(&inner, nil)})

	logger := slog.New(h).WithGroup("outer").WithGroup("mid")
	logger.Info("grouped", "k", "v", slog.Group("g", slog.String("a", "1")), slog.Any("", "dropped"))

	entries := readEntries(t, filepath.Join(dir, "test.jsonl"))
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	attrs, ok := entries[0]["attrs"].(map[string]any)
	if !ok {
		t.Fatalf("attrs missing: %v", entries[0])
	}
	if attrs["outer.mid.k"] != "v" {
		t.Fatalf("grouped key missing: %v", attrs)
	}
	g, ok := attrs["outer.mid.g"].(map[string]any)
	if !ok || g["outer.mid.g.a"] != "1" {
		t.Fatalf("nested group = %v", attrs["outer.mid.g"])
	}
	if len(attrs) != 2 {
		t.Fatalf("empty-key attr was not dropped: %v", attrs)
	}
	if !strings.Contains(inner.String(), `"outer":{"mid":{"k":"v"`) {
		t.Fatalf("inner handler did not receive the group: %s", inner.String())
	}
}

func TestHandler_WithAttrs_ForwardsToInner(t *testing.T) {
	var inner bytes.Buffer
	h, _ := newTestHandler(t, Options{Inner: slog.NewJSONHandler(&inner, nil)})
	slog.New(h).With("req", "r1").Info("hello")
	if !strings.Contains(inner.String(), `"req":"r1"`) {
		t.Fatalf("inner handler missing attrs: %s", inner.String())
	}
}

func TestHandler_ServiceAndSourceAttrsArePromoted(t *testing.T) {
	h, dir := newTestHandler(t, Options{})
	slog.New(h).Info("m", "service", "other", "source", "file.go:1")

	e := readEntries(t, filepath.Join(dir, "test.jsonl"))[0]
	if e["service"] != "other" {
		t.Fatalf("service = %v, want other", e["service"])
	}
	if e["source"] != "file.go:1" {
		t.Fatalf("source = %v", e["source"])
	}
	if _, ok := e["attrs"]; ok {
		t.Fatalf("promoted attrs left in attrs: %v", e["attrs"])
	}
}

func TestHandler_HandleAfterCloseReturnsWriteError(t *testing.T) {
	h, _ := newTestHandler(t, Options{MaxSize: 1})
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "late", 0))
	var ioErr ErrIO
	if !errors.As(err, &ioErr) || ioErr.Op != "write" {
		t.Fatalf("err = %v, want ErrIO write", err)
	}
}

func TestHandler_RotateFailsWhenActiveFileVanished(t *testing.T) {
	h, dir := newTestHandler(t, Options{MaxSize: 150})
	logger := slog.New(h)
	logger.Info("first")
	if err := os.Remove(filepath.Join(dir, "test.jsonl")); err != nil {
		t.Fatal(err)
	}
	err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, strings.Repeat("x", 200), 0))
	var ioErr ErrIO
	if !errors.As(err, &ioErr) || ioErr.Op != "rotate" {
		t.Fatalf("err = %v, want ErrIO rotate", err)
	}
}

func TestHandler_RotationCullsByMaxAge(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "test.jsonl.20000101T000000.000000000Z")
	recent := filepath.Join(dir, "test.jsonl.20990101T000000.000000000Z")
	foreign := filepath.Join(dir, "other.jsonl.20000101T000000.000000000Z")
	writeFile(t, old, "{}\n", time.Now().Add(-2*time.Hour))
	writeFile(t, recent, "{}\n", time.Now().Add(-time.Minute))
	writeFile(t, foreign, "{}\n", time.Now().Add(-2*time.Hour))
	if err := os.Mkdir(filepath.Join(dir, "test.jsonl.dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	h, _ := newTestHandler(t, Options{Dir: dir, MaxSize: 150, MaxAge: time.Hour, MaxFiles: 10})
	logger := slog.New(h)
	logger.Info("first")
	logger.Info(strings.Repeat("y", 200))

	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("file older than MaxAge was kept: %v", err)
	}
	for _, p := range []string{recent, foreign, filepath.Join(dir, "test.jsonl.dir")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed: %v", p, err)
		}
	}
	matches, err := filepath.Glob(filepath.Join(dir, "test.jsonl.2*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 2 {
		t.Fatalf("rotated files = %v, want recent plus the new rotation", matches)
	}
}

func TestHandler_RotationKeepsTheNewestMaxFiles(t *testing.T) {
	dir := t.TempDir()
	var history []string
	for i := 1; i <= 4; i++ {
		p := filepath.Join(dir, "test.jsonl.2000010"+strconv.Itoa(i)+"T000000.000000000Z")
		writeFile(t, p, "{}\n", time.Now().Add(time.Duration(i-5)*time.Hour))
		history = append(history, p)
	}

	h, _ := newTestHandler(t, Options{Dir: dir, MaxSize: 150, MaxFiles: 2})
	logger := slog.New(h)
	logger.Info("first")
	logger.Info(strings.Repeat("y", 200))

	for _, p := range history[:3] {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s is beyond MaxFiles but was kept: %v", p, err)
		}
	}
	if _, err := os.Stat(history[3]); err != nil {
		t.Errorf("the newest earlier rotation was removed: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "test.jsonl.2*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 2 {
		t.Fatalf("rotated files = %v, want the newest earlier rotation plus the new one", matches)
	}
}

func TestHandler_RotationWithoutRetentionKeepsEverything(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "test.jsonl.20000101T000000.000000000Z")
	writeFile(t, old, "{}\n", time.Now().Add(-1000*time.Hour))

	h, _ := newTestHandler(t, Options{Dir: dir, MaxSize: 150})
	logger := slog.New(h)
	logger.Info("first")
	logger.Info(strings.Repeat("z", 200))

	if _, err := os.Stat(old); err != nil {
		t.Fatalf("old file removed without a retention policy: %v", err)
	}
}
