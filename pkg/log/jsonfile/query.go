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
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// QueryResult is the paginated output of a Query call. Entries are
// ordered newest-first. NextCursor is non-empty when more results are
// available; pass it back as Filter.Cursor, or its time as Filter.Until,
// to fetch the next page.
type QueryResult struct {
	Entries    []Entry
	NextCursor string
}

// mtimeSlack allows for a file's modification time lagging the time of the
// last entry written to it: the kernel stamps files from a coarser clock.
const mtimeSlack = time.Second

// Query walks files on disk matching the filter and returns the matching
// entries, newest first. Both the live <service>.jsonl and any rotated
// <service>.jsonl.<ts> files are scanned. Rotations older than
// Filter.Since are skipped without parsing.
//
// NextCursor is the RFC3339Nano time of the newest entry that was not
// returned. Entries that share one time are never split over two pages, so
// a page can exceed Filter.Limit by the entries that tie with its last one.
func Query(dir string, filter Filter) (QueryResult, error) {
	if dir == "" {
		return QueryResult{}, ErrInvalidConfig{Field: "Dir", Reason: "cannot be empty"}
	}
	if filter.Cursor != "" {
		cursor, err := time.Parse(time.RFC3339Nano, filter.Cursor)
		if err != nil {
			return QueryResult{}, ErrInvalidConfig{Field: "Cursor", Reason: "must be the NextCursor of an earlier query"}
		}
		if filter.Until.IsZero() || cursor.Before(filter.Until) {
			filter.Until = cursor
		}
	}
	files, err := listLogFiles(dir)
	if err != nil {
		return QueryResult{}, err
	}
	if !filter.Since.IsZero() {
		files = pruneOldFiles(files, filter.Since)
	}
	// newest first
	sort.Slice(files, func(i, j int) bool {
		return files[i].mtime.After(files[j].mtime)
	})

	if filter.Limit <= 0 {
		filter.Limit = 200
	}

	var out []Entry
	for _, f := range files {
		// Once a page and its cursor are known, a file last written
		// before the cursor holds nothing newer, and neither do the
		// files after it.
		if n := pageEnd(out, filter.Limit); n < len(out) && f.mtime.Add(mtimeSlack).Before(out[n].Time) {
			break
		}
		entries, err := scanFile(f.path, filter)
		if errors.Is(err, os.ErrNotExist) {
			continue // culled since the directory was read
		}
		if err != nil {
			return QueryResult{}, err
		}
		out = trimToPage(append(out, entries...), filter.Limit)
	}

	n := pageEnd(out, filter.Limit)
	if n == len(out) {
		return QueryResult{Entries: out}, nil
	}
	return QueryResult{
		Entries:    out[:n],
		NextCursor: out[n].Time.UTC().Format(time.RFC3339Nano),
	}, nil
}

// pageEnd returns how many of the newest-first entries form the first page:
// limit, extended over the entries that share the time of the last one.
func pageEnd(entries []Entry, limit int) int {
	if len(entries) <= limit {
		return len(entries)
	}
	n := limit
	for n < len(entries) && entries[n].Time.Equal(entries[n-1].Time) {
		n++
	}
	return n
}

// trimToPage sorts entries newest first and drops everything after the first
// page and the one entry that gives its cursor. Entries added later can only
// move the end of the page to a newer time, so nothing dropped is needed.
func trimToPage(entries []Entry, limit int) []Entry {
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].Time.After(entries[j].Time)
	})
	n := pageEnd(entries, limit)
	if n == len(entries) {
		return entries
	}
	clear(entries[n+1:]) // release what the dropped entries refer to
	return entries[:n+1]
}

// ListServices returns the service names found in dir: the name of every
// JSON-lines file, and the service of every entry in the live files. A
// subsystem that logs under its own service into the daemon's file is
// listed until that file rotates; rotated files are not parsed, because
// they can add up to far more than a pulldown should read. Used by the
// WebUI service-selector.
func ListServices(dir string) ([]string, error) {
	if dir == "" {
		return nil, ErrInvalidConfig{Field: "Dir", Reason: "cannot be empty"}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, ErrIO{Op: "readdir", Path: dir, Err: err}
	}
	seen := map[string]struct{}{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".jsonl") &&
			!strings.Contains(name, ".jsonl.") {
			continue
		}
		// active: foo.jsonl   rotated: foo.jsonl.<ts>
		base := name
		if i := strings.Index(base, ".jsonl"); i > 0 {
			base = base[:i]
		}
		if base == "" {
			continue
		}
		seen[base] = struct{}{}
		if !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		err := eachEntry(filepath.Join(dir, name), func(entry Entry) {
			if entry.Service != "" {
				seen[entry.Service] = struct{}{}
			}
		})
		if errors.Is(err, os.ErrNotExist) {
			continue // rotated since the directory was read
		}
		if err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

type logFile struct {
	path  string
	mtime time.Time
}

// listLogFiles returns every live and rotated file in dir. The file name is
// not matched against a service filter: an entry can carry another service
// than the file it is in.
func listLogFiles(dir string) ([]logFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, ErrIO{Op: "readdir", Path: dir, Err: err}
	}

	var out []logFile
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.Contains(name, ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, logFile{filepath.Join(dir, name), info.ModTime()})
	}
	return out, nil
}

func pruneOldFiles(files []logFile, since time.Time) []logFile {
	kept := files[:0]
	for _, f := range files {
		if f.mtime.Before(since) {
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

// scanFile reads a JSON-lines file and returns the entries matching
// the filter. With a Filter.Limit it returns only the newest page of them
// and the entry after it, and holds no more than about twice that while
// reading.
func scanFile(path string, filter Filter) ([]Entry, error) {
	var out []Entry
	trimAt := 2 * (filter.Limit + 1)
	err := eachEntry(path, func(e Entry) {
		if !filter.matches(e) {
			return
		}
		out = append(out, e)
		if filter.Limit > 0 && len(out) >= trimAt {
			out = trimToPage(out, filter.Limit)
			// Entries of one time can make a page longer than the limit.
			trimAt = 2 * len(out)
		}
	})
	if err != nil {
		return nil, err
	}
	if filter.Limit > 0 {
		out = trimToPage(out, filter.Limit)
	}
	return out, nil
}

// eachEntry calls visit for every entry of a JSON-lines file, in file order.
// Lines that do not parse are skipped.
func eachEntry(path string, visit func(Entry)) error {
	f, err := os.Open(path)
	if err != nil {
		return ErrIO{Op: "open", Path: path, Err: err}
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	// raise scanner buffer ceiling; default 64KB is too small for
	// stack traces or structured payloads
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		visit(e)
	}
	if err := sc.Err(); err != nil && err != io.EOF {
		return ErrIO{Op: "scan", Path: path, Err: err}
	}
	return nil
}
