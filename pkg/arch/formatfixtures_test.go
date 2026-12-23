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

package arch_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// formatFixtureGuard is the guard id of the stored-format fixtures.
const formatFixtureGuard = "format-fixtures"

// formatFixturesDir holds one directory per listed format, one subdirectory
// per released version, each with the stored files of that version.
const formatFixturesDir = "pkg/arch/testdata/formats"

// formatFixtureTests are the tests a package of each format declares: one
// reads every stored fixture through the format's real reader, one shows an
// unknown version is refused by a typed error that names it.
var formatFixtureTests = []string{
	"TestFormat_ReadsEveryReleasedVersion",
	"TestFormat_UnknownVersionIsTypedError",
}

// formatFixtureTestPackage names the package that holds a format's tests
// when it is not the format's owner: the host attestation manifest type is
// owned by pkg/attestation/manifest, but read from storage by
// pkg/attestation/store.
var formatFixtureTestPackage = map[string]string{
	"host-attestation-manifest": "pkg/attestation/store",
}

// TestFormatFixtures_EveryListedFormatIsRead checks that every surface the
// public-surface list guards by format fixtures has a stored fixture of its
// version under pkg/arch/testdata/formats/<name>/<version>/, and that a
// package of the format declares both TestFormat_ tests that read it and
// refuse an unknown version.
//
// Public surface guard: format-fixtures.
func TestFormatFixtures_EveryListedFormatIsRead(t *testing.T) {
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	formats := 0
	for _, s := range list.Surfaces {
		if s.Guard == formatFixtureGuard {
			formats++
		}
	}
	if formats == 0 {
		t.Fatalf("no surface in %s is guarded by %s", publicSurfaceListPath, formatFixtureGuard)
	}
	reportProblems(t, checkFormatFixtures(root, list))
}

// TestFormatFixtures_ReportsAMissingFixtureOrTest shows the check refuses a
// listed format with no fixture of its version, one whose fixture directory
// is empty, and one whose package lacks a TestFormat_ test.
func TestFormatFixtures_ReportsAMissingFixtureOrTest(t *testing.T) {
	const bothTests = "package fake\n\nimport \"testing\"\n\n" +
		"func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {}\n\n" +
		"func TestFormat_UnknownVersionIsTypedError(t *testing.T) {}\n"
	const readOnly = "package fake\n\nimport \"testing\"\n\n" +
		"func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {}\n"
	root := writeFixture(t, map[string]string{
		"pkg/ok/format_fixtures_test.go":                 bothTests,
		formatFixturesDir + "/ok-format/1/data.json":     "{}",
		"pkg/nofixture/format_fixtures_test.go":          bothTests,
		formatFixturesDir + "/no-fixture/2/data.json":    "{}",
		"pkg/notest/format_fixtures_test.go":             readOnly,
		formatFixturesDir + "/no-test/1/data.json":       "{}",
		"pkg/empty/format_fixtures_test.go":              bothTests,
		formatFixturesDir + "/empty-fixture/1/.keep.txt": "",
	})
	if err := os.Remove(filepath.Join(root, formatFixturesDir, "empty-fixture", "1", ".keep.txt")); err != nil {
		t.Fatal(err)
	}
	list := surfaceList{Surfaces: []surfaceEntry{
		{Name: "ok-format", Version: "1", Owner: "pkg/ok", Guard: formatFixtureGuard},
		{Name: "no-fixture", Version: "1", Owner: "pkg/nofixture", Guard: formatFixtureGuard},
		{Name: "no-test", Version: "1", Owner: "pkg/notest", Guard: formatFixtureGuard},
		{Name: "empty-fixture", Version: "1", Owner: "pkg/empty", Guard: formatFixtureGuard},
		{Name: "other-guard", Version: "1", Owner: "pkg/none", Guard: "some-other-guard"},
	}}
	problems := checkFormatFixtures(root, list)
	requireProblem(t, problems, "no-fixture: no stored fixture of version 1")
	requireProblem(t, problems, "no-test: pkg/notest declares no TestFormat_UnknownVersionIsTypedError")
	requireProblem(t, problems, "empty-fixture: the fixture directory "+formatFixturesDir+"/empty-fixture/1 is empty")
	if len(problems) != 3 {
		t.Fatalf("want exactly the three problems, got %q", problems)
	}
}

// checkFormatFixtures returns one problem per format-fixtures surface of
// list whose fixture of its version is missing or empty under root, or
// whose test package does not declare both formatFixtureTests.
func checkFormatFixtures(root string, list surfaceList) []string {
	var problems []string
	for _, s := range list.Surfaces {
		if s.Guard != formatFixtureGuard {
			continue
		}
		dir := formatFixturesDir + "/" + s.Name + "/" + s.Version
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: no stored fixture of version %s under %s", s.Name, s.Version, dir))
		case len(entries) == 0:
			problems = append(problems, fmt.Sprintf("%s: the fixture directory %s is empty", s.Name, dir))
		}
		pkg := s.Owner
		if p, ok := formatFixtureTestPackage[s.Name]; ok {
			pkg = p
		}
		declared, err := declaredTestFuncs(filepath.Join(root, filepath.FromSlash(pkg)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: read the tests of %s: %v", s.Name, pkg, err))
			continue
		}
		for _, name := range formatFixtureTests {
			if !declared[name] {
				problems = append(problems, fmt.Sprintf("%s: %s declares no %s", s.Name, pkg, name))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// declaredTestFuncs returns the names of the top-level functions declared
// in the _test.go files of dir.
func declaredTestFuncs(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
				names[fn.Name.Name] = true
			}
		}
	}
	return names, nil
}
