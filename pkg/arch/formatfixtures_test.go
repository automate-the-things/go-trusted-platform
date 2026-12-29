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
	"go/build"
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
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	reportProblems(t, checkFormatFixtures(root, list, ci))
}

// TestFormatFixtures_ReportsAMissingFixtureOrTest shows the check refuses a
// listed format with no fixture of its version, one whose fixture directory
// is empty, and one whose package lacks a TestFormat_ test, or declares it in
// a file CI does not build, without a test's signature, where the
// Makefile test filters drop it, or in a package CI does not run (outside
// its trees, under testdata, vendored, or in a nested module).
func TestFormatFixtures_ReportsAMissingFixtureOrTest(t *testing.T) {
	const bothTests = "package fake\n\nimport \"testing\"\n\n" +
		"func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {}\n\n" +
		"func TestFormat_UnknownVersionIsTypedError(t *testing.T) {}\n"
	const readOnly = "package fake\n\nimport \"testing\"\n\n" +
		"func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {}\n"
	const wrongSignature = "package fake\n\nimport \"testing\"\n\n" +
		"func TestFormat_ReadsEveryReleasedVersion(b *testing.B) {}\n\n" +
		"func TestFormat_UnknownVersionIsTypedError(t *testing.T) {}\n"
	root := writeFixture(t, map[string]string{
		"go.mod":                         "module example.com/fake\n\ngo 1.22\n",
		"Makefile":                       "TEST_SKIP := TestOther\nTEST_EXCLUDE := pkg/dropped$$\nRACE_EXCLUDE := pkg/raced$$\nTEST_UNIT_PKGS := ./pkg/ok/\n",
		"pkg/ok/format_fixtures_test.go": bothTests,
		formatFixturesDir + "/ok-format/1/data.json":              "{}",
		"pkg/nofixture/format_fixtures_test.go":                   bothTests,
		formatFixturesDir + "/no-fixture/2/data.json":             "{}",
		"pkg/notest/format_fixtures_test.go":                      readOnly,
		formatFixturesDir + "/no-test/1/data.json":                "{}",
		"pkg/empty/format_fixtures_test.go":                       bothTests,
		formatFixturesDir + "/empty-fixture/1/.keep.txt":          "",
		"pkg/excluded/format_fixtures_test.go":                    "//go:build format_fixture_never_set\n\n" + bothTests,
		formatFixturesDir + "/build-excluded/1/data.json":         "{}",
		"pkg/badsig/format_fixtures_test.go":                      wrongSignature,
		formatFixturesDir + "/wrong-signature/1/data.json":        "{}",
		"pkg/dropped/format_fixtures_test.go":                     bothTests,
		formatFixturesDir + "/ci-dropped/1/data.json":             "{}",
		"pkg/raced/format_fixtures_test.go":                       bothTests,
		formatFixturesDir + "/race-dropped/1/data.json":           "{}",
		"tools/outside/format_fixtures_test.go":                   bothTests,
		formatFixturesDir + "/not-discovered/1/data.json":         "{}",
		"pkg/a/testdata/b/format_fixtures_test.go":                bothTests,
		formatFixturesDir + "/in-testdata/1/data.json":            "{}",
		"pkg/a/vendor/example.org/format/format_fixtures_test.go": bothTests,
		formatFixturesDir + "/vendored/1/data.json":               "{}",
		"pkg/nested/go.mod":                                       "module example.com/nested\n\ngo 1.22\n",
		"pkg/nested/format/format_fixtures_test.go":               bothTests,
		formatFixturesDir + "/nested-module/1/data.json":          "{}",
		"pkg/vendor/format_fixtures_test.go":                      bothTests,
		formatFixturesDir + "/named-vendor/1/data.json":           "{}",
	})
	if err := os.Remove(filepath.Join(root, formatFixturesDir, "empty-fixture", "1", ".keep.txt")); err != nil {
		t.Fatal(err)
	}
	list := surfaceList{Surfaces: []surfaceEntry{
		{Name: "ok-format", Version: "1", Owner: "pkg/ok", Guard: formatFixtureGuard},
		{Name: "no-fixture", Version: "1", Owner: "pkg/nofixture", Guard: formatFixtureGuard},
		{Name: "no-test", Version: "1", Owner: "pkg/notest", Guard: formatFixtureGuard},
		{Name: "empty-fixture", Version: "1", Owner: "pkg/empty", Guard: formatFixtureGuard},
		{Name: "build-excluded", Version: "1", Owner: "pkg/excluded", Guard: formatFixtureGuard},
		{Name: "wrong-signature", Version: "1", Owner: "pkg/badsig", Guard: formatFixtureGuard},
		{Name: "ci-dropped", Version: "1", Owner: "pkg/dropped", Guard: formatFixtureGuard},
		{Name: "race-dropped", Version: "1", Owner: "pkg/raced", Guard: formatFixtureGuard},
		{Name: "not-discovered", Version: "1", Owner: "tools/outside", Guard: formatFixtureGuard},
		{Name: "in-testdata", Version: "1", Owner: "pkg/a/testdata/b", Guard: formatFixtureGuard},
		{Name: "vendored", Version: "1", Owner: "pkg/a/vendor/example.org/format", Guard: formatFixtureGuard},
		{Name: "nested-module", Version: "1", Owner: "pkg/nested/format", Guard: formatFixtureGuard},
		{Name: "named-vendor", Version: "1", Owner: "pkg/vendor", Guard: formatFixtureGuard},
		{Name: "other-guard", Version: "1", Owner: "pkg/none", Guard: "some-other-guard"},
	}}
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	problems := checkFormatFixtures(root, list, ci)
	requireProblem(t, problems, "no-fixture: no stored fixture of version 1")
	requireProblem(t, problems, "no-test: pkg/notest declares no TestFormat_UnknownVersionIsTypedError")
	requireProblem(t, problems, "empty-fixture: the fixture directory "+formatFixturesDir+"/empty-fixture/1 is empty")
	for _, name := range formatFixtureTests {
		requireProblem(t, problems, "build-excluded: pkg/excluded declares no "+name+" that CI runs: go test does not build pkg/excluded/format_fixtures_test.go")
		requireProblem(t, problems, "ci-dropped: pkg/dropped declares no "+name+" that CI runs: make test drops example.com/fake/pkg/dropped")
		requireProblem(t, problems, "race-dropped: pkg/raced declares no "+name+" that CI runs: make test-race drops example.com/fake/pkg/raced")
		requireProblem(t, problems, "not-discovered: tools/outside declares no "+name+" that CI runs: make test does not run example.com/fake/tools/outside")
		requireProblem(t, problems, "in-testdata: pkg/a/testdata/b declares no "+name+" that CI runs: make test does not run example.com/fake/pkg/a/testdata/b")
		requireProblem(t, problems, "vendored: pkg/a/vendor/example.org/format declares no "+name+" that CI runs: make test does not run example.com/fake/pkg/a/vendor/example.org/format")
		requireProblem(t, problems, "nested-module: pkg/nested/format declares no "+name+" that CI runs: make test does not run example.com/fake/pkg/nested/format")
	}
	requireProblem(t, problems, "wrong-signature: pkg/badsig declares no TestFormat_ReadsEveryReleasedVersion that CI runs: pkg/badsig/format_fixtures_test.go declares it, but not as func(*testing.T)")
	if len(problems) != 18 {
		t.Fatalf("want exactly the eighteen problems, got %q", problems)
	}
}

// checkFormatFixtures returns one problem per format-fixtures surface of
// list whose fixture of its version is missing or empty under root, or
// whose test package does not declare both formatFixtureTests as tests CI
// builds and runs (ci holds root's Makefile test filter).
func checkFormatFixtures(root string, list surfaceList, ci ciTestFilter) []string {
	var problems []string
	bctx, err := ciBuildContext()
	if err != nil {
		return []string{fmt.Sprintf("format fixtures: %v", err)}
	}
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
		declared, notRun, err := declaredTestFuncs(bctx, ci, root, pkg)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: read the tests of %s: %v", s.Name, pkg, err))
			continue
		}
		for _, name := range formatFixtureTests {
			if declared[name] {
				continue
			}
			if why, ok := notRun[name]; ok {
				problems = append(problems, fmt.Sprintf("%s: %s declares no %s that CI runs: %s", s.Name, pkg, name, why))
				continue
			}
			problems = append(problems, fmt.Sprintf("%s: %s declares no %s", s.Name, pkg, name))
		}
	}
	sort.Strings(problems)
	return problems
}

// declaredTestFuncs returns the names of the tests that `make test` builds
// and runs in the package at rel (a slash-separated directory under root),
// and, for each other top-level function of its _test.go files, why CI does
// not run it as a test: its file is not built under the CI build, it does
// not have a test's signature, or the Makefile test filter skips it.
func declaredTestFuncs(bctx build.Context, ci ciTestFilter, root, rel string) (map[string]bool, map[string]string, error) {
	dir := filepath.Join(root, filepath.FromSlash(rel))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	names := map[string]bool{}
	notRun := map[string]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, err
		}
		built, whyNotBuilt, err := guardFileBuilt(bctx, dir, e.Name())
		if err != nil {
			return nil, nil, err
		}
		testingName := testingImportName(f)
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name := fn.Name.Name
			switch {
			case !built:
				notRun[name] = fmt.Sprintf("go test does not build %s/%s (%s)", rel, e.Name(), whyNotBuilt)
			case !isGoTest(fn, testingName):
				notRun[name] = fmt.Sprintf("%s/%s declares it, but not as func(*testing.T)", rel, e.Name())
			default:
				if why := ci.skipped(rel, name); why != "" {
					notRun[name] = why
					continue
				}
				names[name] = true
			}
		}
	}
	return names, notRun, nil
}
