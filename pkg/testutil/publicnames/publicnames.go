// Copyright (c) 2026 Automate The Things, LLC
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

// Package publicnames compares the public names a package owns
// (configuration keys, permission names, error codes, audit record names and
// metric names) with the checked file that lists them:
// pkg/arch/testdata/names/<kind>/<owner>.golden (SPEC row
// public-surface-stability, docs/public-surface/README.md).
//
// Only tests import it: it registers the test flag -update, which rewrites
// the files (make update-public-surface).
package publicnames

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Dir is the module-relative directory of the files, one directory per kind.
const Dir = "pkg/arch/testdata/names"

// RewriteCommand rewrites every file from the code.
const RewriteCommand = "make update-public-surface"

// The kinds of public names, each a directory under Dir.
const (
	KindConfigKeys  = "configuration-keys"
	KindPermissions = "permissions"
	KindErrorCodes  = "error-codes"
	KindAudit       = "audit-records"
	KindMetrics     = "metrics"
)

var update = flag.Bool("update", false, "rewrite the public-name files under "+Dir+" from the code ("+RewriteCommand+")")

// Updating reports whether the test run rewrites the files. A package that has
// golden files of its own reads it, since a test binary has one -update flag.
func Updating() bool { return *update }

// defaultMark separates a line's type from its default.
const defaultMark = " default="

// Entry is one public name.
type Entry struct {
	// Name is the name itself. It holds no space.
	Name string
	// Type is what a user of the name depends on beside it: a setting's
	// type, an operation's permission, an error's domain, a metric's type
	// and labels.
	Type string
	// Default is a setting's default as it is written; empty for a name
	// that has none.
	Default string
}

func (e Entry) String() string {
	s := e.Name
	if e.Type != "" {
		s += " " + e.Type
	}
	if e.Default != "" {
		s += defaultMark + e.Default
	}
	return s
}

// Diff is what differs between a file and the code, one text per name.
type Diff struct {
	// Removed and Changed (another type) break whoever uses the name.
	Removed, Changed []string
	// Added and Defaults (another default) break nobody: they are listed,
	// and a changed default goes into the release notes.
	Added, Defaults []string
}

// Empty reports whether nothing differs.
func (d Diff) Empty() bool { return !d.Refused() && len(d.Added)+len(d.Defaults) == 0 }

// Refused reports whether a name was removed or changed its type, which the
// freeze refuses. An added name or a changed default alone is not refused.
func (d Diff) Refused() bool { return len(d.Removed)+len(d.Changed) > 0 }

func (d Diff) String() string {
	var b strings.Builder
	for _, part := range []struct {
		title string
		names []string
	}{
		{"removed", d.Removed},
		{"changed", d.Changed},
		{"added", d.Added},
		{"changed default (allowed; list it in the release notes)", d.Defaults},
	} {
		for _, name := range part.names {
			fmt.Fprintf(&b, "  %s: %s\n", part.title, name)
		}
	}
	return b.String()
}

// Compare names what differs between the names a file lists and the names
// the code has.
func Compare(file, code []Entry) Diff {
	var d Diff
	now := map[string]Entry{}
	for _, e := range code {
		now[e.Name] = e
	}
	before := map[string]bool{}
	for _, old := range file {
		before[old.Name] = true
		e, ok := now[old.Name]
		switch {
		case !ok:
			d.Removed = append(d.Removed, old.String())
		case e.Type != old.Type:
			d.Changed = append(d.Changed, fmt.Sprintf("%s: was %q, is %q", old.Name, old.Type, e.Type))
		case e.Default != old.Default:
			d.Defaults = append(d.Defaults, fmt.Sprintf("%s: was %s, is %s", old.Name, old.Default, e.Default))
		}
	}
	for _, e := range code {
		if !before[e.Name] {
			d.Added = append(d.Added, e.String())
		}
	}
	return d
}

// Parse reads a file's text.
func Parse(text string) []Entry {
	var out []Entry
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, def, _ := strings.Cut(line, defaultMark)
		name, typ, _ := strings.Cut(line, " ")
		out = append(out, Entry{Name: name, Type: typ, Default: def})
	}
	return out
}

// Render writes the file's text: a header and the sorted names. It refuses
// a name listed twice and one the file cannot carry.
func Render(kind string, entries []Entry) (string, error) {
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	fmt.Fprintf(&b, "# Public names: %s. Public surface guard public-names (docs/public-surface/README.md).\n", kind)
	fmt.Fprintf(&b, "# Written by %s; review the diff.\n", RewriteCommand)
	for i, e := range sorted {
		if e.Name == "" || strings.ContainsAny(e.Name, " \n#") || strings.Contains(e.String(), "\n") || strings.Contains(e.Type, defaultMark) {
			return "", fmt.Errorf("the name %q (type %q) cannot be written on one line of a names file", e.Name, e.Type)
		}
		if i > 0 && sorted[i-1].Name == e.Name {
			return "", fmt.Errorf("the name %q is listed twice", e.Name)
		}
		b.WriteString(e.String() + "\n")
	}
	return b.String(), nil
}

// MatchFile fails when the names differ from the kind's file of owner, and
// names each one that was removed, changed or added. With -update it
// rewrites the file. The test runs in its package's directory.
func MatchFile(t testing.TB, kind, owner string, entries []Entry) {
	t.Helper()
	if len(entries) == 0 {
		t.Fatalf("%s of %s: the code gave no name", kind, owner)
	}
	got, err := Render(kind, entries)
	if err != nil {
		t.Fatalf("%s of %s: %v", kind, owner, err)
	}
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	rel := Dir + "/" + kind + "/" + owner + ".golden"
	path := filepath.Join(root, filepath.FromSlash(rel))
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v; write it with: %s", rel, err, RewriteCommand)
	}
	if string(want) == got {
		return
	}
	diff := Compare(Parse(string(want)), Parse(got))
	if diff.Empty() {
		t.Fatalf("%s lists the names of the code in another form; rewrite it with: %s", rel, RewriteCommand)
	}
	t.Fatalf("%s differs from the code:\n%srewrite it with: %s, then review the diff", rel, diff, RewriteCommand)
}

// moduleRoot walks up from the working directory to the module's go.mod.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod above the test's directory")
		}
		dir = parent
	}
}
