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
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// writeFile writes data to path and sets its modification time.
func writeFile(t *testing.T, path, data string, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o640); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

func TestQuery_Errors(t *testing.T) {
	plain := filepath.Join(t.TempDir(), "plain")
	writeFile(t, plain, "x", time.Now())

	if _, err := Query("", Filter{}); !errors.As(err, new(ErrInvalidConfig)) {
		t.Fatalf("Query empty dir err = %v, want ErrInvalidConfig", err)
	}
	if _, err := Query(plain, Filter{}); !errors.As(err, new(ErrIO)) {
		t.Fatalf("Query on a file err = %v, want ErrIO", err)
	}
	res, err := Query(plain+"-missing", Filter{})
	if err != nil || len(res.Entries) != 0 {
		t.Fatalf("Query missing dir = %v, %v; want empty, nil", res, err)
	}

	if _, err := ListServices(""); !errors.As(err, new(ErrInvalidConfig)) {
		t.Fatalf("ListServices empty dir err = %v, want ErrInvalidConfig", err)
	}
	if _, err := ListServices(plain); !errors.As(err, new(ErrIO)) {
		t.Fatalf("ListServices on a file err = %v, want ErrIO", err)
	}
	svcs, err := ListServices(plain + "-missing")
	if err != nil || svcs != nil {
		t.Fatalf("ListServices missing dir = %v, %v; want nil, nil", svcs, err)
	}

	if _, err := scanFile(plain+"-missing", Filter{}); !errors.As(err, new(ErrIO)) {
		t.Fatalf("scanFile missing err = %v, want ErrIO", err)
	}
}

func TestQuery_SinceLimitAndCursor(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().UTC().Add(-time.Hour)
	var lines []string
	for i := 0; i < 3; i++ {
		ts := base.Add(time.Duration(i) * time.Minute).Format(time.RFC3339Nano)
		lines = append(lines, `{"time":"`+ts+`","level":"INFO","msg":"m","service":"svc"}`)
	}
	lines = append(lines, "not json")
	writeFile(t, filepath.Join(dir, "svc.jsonl"), strings.Join(lines, "\n")+"\n", time.Now())
	writeFile(t, filepath.Join(dir, "svc.jsonl.old"),
		`{"time":"2000-01-01T00:00:00Z","level":"INFO","msg":"stale","service":"svc"}`+"\n",
		time.Now().Add(-48*time.Hour))
	if err := os.Mkdir(filepath.Join(dir, "x.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := Query(dir, Filter{Since: base.Add(-time.Hour), Limit: 2})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(res.Entries))
	}
	if !res.Entries[0].Time.Equal(base.Add(2 * time.Minute)) {
		t.Fatalf("first entry not newest: %v", res.Entries[0].Time)
	}
	if want := base.Format(time.RFC3339Nano); res.NextCursor != want {
		t.Fatalf("NextCursor = %q, want %q", res.NextCursor, want)
	}

	all, err := Query(dir, Filter{})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(all.Entries) != 4 || all.NextCursor != "" {
		t.Fatalf("unfiltered = %d entries, cursor %q; want 4, empty", len(all.Entries), all.NextCursor)
	}
}

// logLine returns one on-disk line for msg at ts.
func logLine(ts time.Time, msg string) string {
	return `{"time":"` + ts.UTC().Format(time.RFC3339Nano) + `","level":"INFO","msg":"` + msg + `","service":"svc"}` + "\n"
}

func TestQuery_FollowingTheCursorReturnsEachEntryOnce(t *testing.T) {
	base := time.Now().UTC().Add(-time.Hour)
	minute := func(i int) time.Time { return base.Add(time.Duration(i) * time.Minute) }

	cases := []struct {
		name  string
		times []time.Time // oldest first
		limit int
		pages []int
	}{
		{"distinct times, one per page", []time.Time{minute(0), minute(1), minute(2), minute(3)}, 1, []int{1, 1, 1, 1}},
		{"distinct times, uneven last page", []time.Time{minute(0), minute(1), minute(2)}, 2, []int{2, 1}},
		{"entries of one time stay on one page", []time.Time{minute(0), minute(1), minute(1), minute(1), minute(2)}, 2, []int{4, 1}},
	}
	// The REST route passes the cursor back as until, a Go caller as Cursor.
	follow := map[string]func(*testing.T, *Filter, string){
		"cursor": func(_ *testing.T, f *Filter, cursor string) { f.Cursor = cursor },
		"until": func(t *testing.T, f *Filter, cursor string) {
			until, err := time.Parse(time.RFC3339, cursor)
			if err != nil {
				t.Fatalf("cursor %q is not a time: %v", cursor, err)
			}
			f.Until = until
		},
	}
	for _, tc := range cases {
		for name, next := range follow {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				var data string
				for i, ts := range tc.times {
					data += logLine(ts, "m"+strconv.Itoa(i))
				}
				writeFile(t, filepath.Join(dir, "svc.jsonl"), data, time.Now())

				seen := map[string]int{}
				filter := Filter{Limit: tc.limit}
				for i, want := range tc.pages {
					res, err := Query(dir, filter)
					if err != nil {
						t.Fatalf("page %d: %v", i, err)
					}
					if len(res.Entries) != want {
						t.Fatalf("page %d = %d entries, want %d", i, len(res.Entries), want)
					}
					for _, e := range res.Entries {
						seen[e.Msg]++
					}
					if last := i == len(tc.pages)-1; last != (res.NextCursor == "") {
						t.Fatalf("page %d of %d has cursor %q", i, len(tc.pages), res.NextCursor)
					}
					if res.NextCursor != "" {
						next(t, &filter, res.NextCursor)
					}
				}
				for i := range tc.times {
					if n := seen["m"+strconv.Itoa(i)]; n != 1 {
						t.Errorf("entry m%d returned %d times, want once", i, n)
					}
				}
			})
		}
	}
}

func TestQuery_CursorDoesNotWidenUntil(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().UTC().Add(-time.Hour)
	writeFile(t, filepath.Join(dir, "svc.jsonl"),
		logLine(base, "old")+logLine(base.Add(time.Minute), "new"), time.Now())

	res, err := Query(dir, Filter{Until: base, Cursor: base.Add(time.Hour).Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Msg != "old" {
		t.Fatalf("entries = %v, want only the one at Until", res.Entries)
	}
}

func TestQuery_RejectsACursorItDidNotIssue(t *testing.T) {
	var invalid ErrInvalidConfig
	if _, err := Query(t.TempDir(), Filter{Cursor: "page-2"}); !errors.As(err, &invalid) || invalid.Field != "Cursor" {
		t.Fatalf("Query = %v, want ErrInvalidConfig for Cursor", err)
	}
}

// The file written last does not hold every newest entry: other services
// write their own files at the same time.
func TestQuery_PageTakesTheNewestEntriesOfAllFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	var busy string
	for i := 0; i < 10; i++ {
		busy += logLine(now.Add(time.Duration(i-60)*time.Minute), "busy")
	}
	writeFile(t, filepath.Join(dir, "busy.jsonl"), busy, now)
	writeFile(t, filepath.Join(dir, "quiet.jsonl"), logLine(now.Add(-time.Minute), "quiet"), now.Add(-time.Minute))

	res, err := Query(dir, Filter{Limit: 1})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Msg != "quiet" {
		t.Fatalf("entries = %v, want the newest entry, from quiet.jsonl", res.Entries)
	}
}

// A scan keeps one page and the entry after it, however many entries match.
func TestScanFile_KeepsOnePageAndItsCursor(t *testing.T) {
	base := time.Now().UTC().Add(-time.Hour)
	var data string
	for i := 0; i < 50; i++ {
		// Pairs of one time, out of order between the pairs.
		data += logLine(base.Add(time.Duration((i/2)*7%25)*time.Minute), "m"+strconv.Itoa(i))
	}
	path := filepath.Join(t.TempDir(), "svc.jsonl")
	writeFile(t, path, data, time.Now())

	entries, err := scanFile(path, Filter{Limit: 3})
	if err != nil {
		t.Fatalf("scanFile: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("scanFile kept %d entries, want two pairs and the cursor entry", len(entries))
	}
	for i, want := range []int{24, 24, 23, 23, 22} {
		if ts := base.Add(time.Duration(want) * time.Minute); !entries[i].Time.Equal(ts) {
			t.Errorf("entry %d at %v, want %v", i, entries[i].Time, ts)
		}
	}
}

func TestQuery_FindsASubsystemLoggingIntoTheDaemonFile(t *testing.T) {
	h, dir := newTestHandler(t, Options{Service: "platformd"})
	logger := slog.New(h)
	logger.Info("daemon up")
	logger.With("service", "vpn").Info("tunnel up")

	res, err := Query(dir, Filter{Services: []string{"vpn"}})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Msg != "tunnel up" {
		t.Fatalf("entries = %v, want the vpn entry", res.Entries)
	}

	svcs, err := ListServices(dir)
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if strings.Join(svcs, ",") != "platformd,vpn" {
		t.Fatalf("ListServices = %v, want [platformd vpn]", svcs)
	}
}
