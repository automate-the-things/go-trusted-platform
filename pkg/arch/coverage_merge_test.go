package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #3097: the coverage gate's profile comes from the four Race shards. Each
// shard runs `make test-race-cover`, which cuts its profile to the packages
// `make coverage` measures (`make coverage-filter`), and the coverage job runs
// `make coverage-merge`, which merges the shards' profiles and applies the
// 80% gate (`make coverage-gate`). These tests drive the two make targets on
// profiles written here, so the gate's figure and its fail-closed checks are
// pinned without running the suite.

// coverageFixturePkg is a one-file package in the coverage set whose file
// gives the profile blocks real function positions: `go tool cover -func`
// counts a block only inside a function.
const coverageFixturePkg = "github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"

// coverageFixtureFile is that package's file, relative to the repository root.
const coverageFixtureFile = "pkg/api/errclass/errclass.go"

// coverageBlocks returns one profile block per function body of the fixture
// file, as `<import path>/<file>:<line>.<col>,<line>.<col>`.
func coverageBlocks(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot(t), coverageFixtureFile), nil, 0)
	require.NoError(t, err)
	var blocks []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		start, end := fset.Position(fn.Body.Lbrace), fset.Position(fn.Body.Rbrace)
		blocks = append(blocks, fmt.Sprintf("%s/%s:%d.%d,%d.%d", coverageFixturePkg, filepath.Base(coverageFixtureFile), start.Line, start.Column, end.Line, end.Column+1))
	}
	require.GreaterOrEqual(t, len(blocks), 2, "%s needs two functions for the fixture", coverageFixtureFile)
	return blocks
}

// runCoverageMake runs `make -s <target>` at the repository root with vars on
// the command line, outside any parent make's variables, and returns its
// combined output.
func runCoverageMake(t *testing.T, target string, vars ...string) (string, error) {
	t.Helper()
	return runCoverageMakeEnv(t, nil, target, vars...)
}

// runCoverageMakeEnv is runCoverageMake with env's entries set over the
// inherited environment.
func runCoverageMakeEnv(t *testing.T, env []string, target string, vars ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("make", append([]string{"-s", "--no-print-directory", target}, vars...)...)
	cmd.Dir = repoRoot(t)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "MAKEFLAGS=") && !strings.HasPrefix(kv, "MAKEOVERRIDES=") && !strings.HasPrefix(kv, "MFLAGS=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// writeShardProfiles writes race-<n>.out under dir, one per entry of bodies.
func writeShardProfiles(t *testing.T, dir string, bodies ...string) {
	t.Helper()
	for i, b := range bodies {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("race-%d.out", i)), []byte(b), 0o600))
	}
}

func TestCoverageMergeGatesTheShardsMergedProfile(t *testing.T) {
	blocks := coverageBlocks(t)
	// Shard 0 covers 8 statements, shard 1 leaves 2 uncovered: 80.0%.
	shard0 := "mode: atomic\n" + blocks[0] + " 8 3\n"
	shard1 := "mode: atomic\n" + blocks[1] + " 2 0\n"

	t.Run("at the threshold", func(t *testing.T) {
		dir := t.TempDir()
		writeShardProfiles(t, dir, shard0, shard1)
		out, err := runCoverageMake(t, "coverage-merge", "COVERAGE_DIR="+dir, "COVERAGE_SHARDS=2", "COVERAGE_THRESHOLD=80")
		require.NoError(t, err, out)
		require.Contains(t, out, "80.0%")
		merged, err := os.ReadFile(filepath.Join(dir, "coverage.out"))
		require.NoError(t, err)
		require.Equal(t, "mode: atomic\n"+blocks[0]+" 8 3\n"+blocks[1]+" 2 0\n", string(merged), "one mode line, every shard's blocks")
	})

	t.Run("below the threshold", func(t *testing.T) {
		dir := t.TempDir()
		writeShardProfiles(t, dir, shard0, shard1)
		out, err := runCoverageMake(t, "coverage-merge", "COVERAGE_DIR="+dir, "COVERAGE_SHARDS=2", "COVERAGE_THRESHOLD=81")
		require.Error(t, err, out)
		require.Contains(t, out, "below the 81% hard gate")
	})

	t.Run("a shard wrote no profile", func(t *testing.T) {
		dir := t.TempDir()
		writeShardProfiles(t, dir, shard0, shard1)
		out, err := runCoverageMake(t, "coverage-merge", "COVERAGE_DIR="+dir, "COVERAGE_SHARDS=3", "COVERAGE_THRESHOLD=0")
		require.Error(t, err, out)
		require.Contains(t, out, "Race shard 2 of 3 wrote no profile")
	})

	t.Run("a shard profile with a mode line and no block", func(t *testing.T) {
		dir := t.TempDir()
		writeShardProfiles(t, dir, shard0, "mode: atomic\n")
		out, err := runCoverageMake(t, "coverage-merge", "COVERAGE_DIR="+dir, "COVERAGE_SHARDS=2", "COVERAGE_THRESHOLD=0")
		require.Error(t, err, out)
		require.Contains(t, out, "has no coverage block: Race shard 1 of 2 measured nothing")
	})

	t.Run("shards of different modes", func(t *testing.T) {
		dir := t.TempDir()
		writeShardProfiles(t, dir, shard0, "mode: set\n"+blocks[1]+" 2 0\n")
		out, err := runCoverageMake(t, "coverage-merge", "COVERAGE_DIR="+dir, "COVERAGE_SHARDS=2", "COVERAGE_THRESHOLD=0")
		require.Error(t, err, out)
		require.Contains(t, out, "mode: set, not mode: atomic")
	})
}

// TestCoverageFilterKeepsTheCoverageGatesPackages: a Race shard's profile
// also holds TEST_UNIT_PKGS (pkg/app here) and integration helpers, which
// `make coverage` never measured; the filter drops them and keeps the rest.
func TestCoverageFilterKeepsTheCoverageGatesPackages(t *testing.T) {
	blocks := coverageBlocks(t)
	const mod = "github.com/jeremyhahn/go-trusted-platform/"
	raw := "mode: atomic\n" +
		blocks[0] + " 4 1\n" +
		mod + "pkg/app/app.go:10.2,12.3 2 1\n" +
		mod + "test/integration/helpers/surface/surface.go:5.1,6.2 1 0\n" +
		blocks[1] + " 1 0\n"
	dir := t.TempDir()
	in, outFile := filepath.Join(dir, "race-0.raw"), filepath.Join(dir, "race-0.out")
	require.NoError(t, os.WriteFile(in, []byte(raw), 0o600))

	out, err := runCoverageMake(t, "coverage-filter", "COVERAGE_RAW="+in, "COVERAGE_OUT="+outFile)
	require.NoError(t, err, out)
	got, err := os.ReadFile(outFile)
	require.NoError(t, err)
	require.Equal(t, "mode: atomic\n"+blocks[0]+" 4 1\n"+blocks[1]+" 1 0\n", string(got))

	require.NoError(t, os.WriteFile(in, []byte(blocks[0]+" 4 1\n"), 0o600))
	out, err = runCoverageMake(t, "coverage-filter", "COVERAGE_RAW="+in, "COVERAGE_OUT="+outFile)
	require.Error(t, err, out)
	require.Contains(t, out, "has no mode line")
}

// TestCoverageFilterFailsWhenGoListFails: a go list that prints some packages
// and then fails must fail the filter, not shrink the package set (and the
// gate's denominator) to what it printed. A `go` on PATH that answers `list`
// with one package and exit status 1 stands in for it.
func TestCoverageFilterFailsWhenGoListFails(t *testing.T) {
	realGo, err := exec.LookPath("go")
	require.NoError(t, err)
	bin := t.TempDir()
	fake := "#!/bin/sh\nif [ \"$1\" = list ]; then echo " + coverageFixturePkg + "; exit 1; fi\nexec " + realGo + " \"$@\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o700)) //nolint:gosec // test-only executable stub

	blocks := coverageBlocks(t)
	dir := t.TempDir()
	in, outFile := filepath.Join(dir, "race-0.raw"), filepath.Join(dir, "race-0.out")
	require.NoError(t, os.WriteFile(in, []byte("mode: atomic\n"+blocks[0]+" 4 1\n"), 0o600))
	out, err := runCoverageMakeEnv(t, []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")},
		"coverage-filter", "COVERAGE_RAW="+in, "COVERAGE_OUT="+outFile)
	require.Error(t, err, out)
	require.Contains(t, out, "go list of the coverage packages failed")
}

// TestRaceCoverMeasuresRaceExcludedPackages pins the review of #3101: a
// package added to RACE_EXCLUDE (a tracked race) stays in the coverage gate's
// denominator. test-race-cover runs it without -race, under the same tags and
// -covermode=atomic, and its blocks land in the shard's profile beside the
// raced packages'. A `go` on PATH stands in for list (two coverage packages)
// and test (one block per package, its arguments logged).
func TestRaceCoverMeasuresRaceExcludedPackages(t *testing.T) {
	realGo, err := exec.LookPath("go")
	require.NoError(t, err)
	const other = "github.com/jeremyhahn/go-trusted-platform/pkg/api"
	bin, dir := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "go.log")
	fake := `#!/bin/sh
case "$1 $*" in
  "list "*./pkg/...*)
    printf '%s\n' ` + coverageFixturePkg + ` ` + other + `; exit 0 ;;
  "test "*)
    shift; prof=; pkgs=
    for a in "$@"; do
      case "$a" in
        -coverprofile=*) prof=${a#-coverprofile=} ;;
        github.com/*) pkgs="$pkgs $a" ;;
      esac
    done
    echo "test $*" >> ` + log + `
    echo "mode: atomic" > "$prof"
    for p in $pkgs; do echo "$p/f.go:1.1,2.2 1 1" >> "$prof"; done
    exit 0 ;;
esac
exec ` + realGo + ` "$@"
`
	require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o700)) //nolint:gosec // test-only executable stub
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}

	out, err := runCoverageMakeEnv(t, env, "test-race-cover", "COVERAGE_DIR="+dir, "SHARD=0", "SHARDS=1",
		"TEST_UNIT_PKGS=", "RACE_EXCLUDE=/errclass$$")
	require.NoError(t, err, out)
	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	var raced, plain string
	for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.Contains(line, " -race ") {
			raced = line
		} else {
			plain = line
		}
	}
	require.Contains(t, raced, other, "the raced run")
	require.NotContains(t, raced, coverageFixturePkg, "a RACE_EXCLUDE package is never raced")
	require.Contains(t, plain, coverageFixturePkg, "the RACE_EXCLUDE package's run without -race")
	require.Contains(t, plain, "-covermode=atomic")
	got, err := os.ReadFile(filepath.Join(dir, "race-0.out"))
	require.NoError(t, err)
	require.Equal(t, "mode: atomic\n"+other+"/f.go:1.1,2.2 1 1\n"+coverageFixturePkg+"/f.go:1.1,2.2 1 1\n", string(got),
		"one mode line, the raced and the race-excluded package's blocks")
}

// TestRaceCoverResolvesTestUnitPkgs pins the second review of #3101: a
// TEST_UNIT_PKGS entry is a relative path (./pkg/api/errclass/), and
// RACE_EXCLUDE is written against import paths. test-race-cover resolves the
// entries with go list and deduplicates the list, so the explicit copy of a
// race-excluded package that discovery also finds is never raced, and each
// package is tested once. The fake `go` answers the discovery list and test;
// the go list of TEST_UNIT_PKGS is the real one.
func TestRaceCoverResolvesTestUnitPkgs(t *testing.T) {
	realGo, err := exec.LookPath("go")
	require.NoError(t, err)
	const other = "github.com/jeremyhahn/go-trusted-platform/pkg/arch"
	bin, dir := t.TempDir(), t.TempDir()
	log := filepath.Join(dir, "go.log")
	fake := `#!/bin/sh
case "$1 $*" in
  "list "*./pkg/...*)
    printf '%s\n' ` + coverageFixturePkg + ` ` + other + `; exit 0 ;;
  "test "*)
    shift; prof=
    for a in "$@"; do
      case "$a" in
        -coverprofile=*) prof=${a#-coverprofile=} ;;
      esac
    done
    echo "test $*" >> ` + log + `
    echo "mode: atomic" > "$prof"
    exit 0 ;;
esac
exec ` + realGo + ` "$@"
`
	require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o700)) //nolint:gosec // test-only executable stub
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}

	out, err := runCoverageMakeEnv(t, env, "test-race-cover", "COVERAGE_DIR="+dir, "SHARD=0", "SHARDS=1",
		"TEST_UNIT_PKGS=./pkg/api/errclass/ ./pkg/arch/", "RACE_EXCLUDE=/errclass$$")
	require.NoError(t, err, out)
	calls, err := os.ReadFile(log)
	require.NoError(t, err)
	var raced, plain string
	for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.Contains(line, " -race ") {
			raced = line
		} else {
			plain = line
		}
	}
	require.NotContains(t, raced, "errclass", "an explicit TEST_UNIT_PKGS copy of a RACE_EXCLUDE package is never raced")
	require.Contains(t, plain, coverageFixturePkg, "the RACE_EXCLUDE package's run without -race")
	args := strings.Fields(raced + " " + plain)
	for _, p := range []string{other, coverageFixturePkg} {
		n := 0
		for _, a := range args {
			if a == p {
				n++
			}
		}
		require.Equal(t, 1, n, "%s, discovered and in TEST_UNIT_PKGS, is tested once: %s | %s", p, raced, plain)
	}
}

// makeRecipe returns the recipe lines of every rule of target in the
// repository's Makefile (a target-specific variable line has none).
func makeRecipe(t *testing.T, target string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile"))
	require.NoError(t, err)
	var b strings.Builder
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "\t"):
			if in {
				b.WriteString(line)
				b.WriteString("\n")
			}
		case strings.HasPrefix(line, target+":") && !strings.Contains(line, "="):
			in = true
		default:
			in = false
		}
	}
	require.NotEmpty(t, b.String(), "no recipe for %s in the Makefile", target)
	return b.String()
}

// testSelection returns the go test flags of recipe that select tests.
var testSelection = regexp.MustCompile(`\s-(skip|run)[ =]("[^"]*"|\S+)`)

// TestCoverageRunsTheTestsCoverageRan: the Race shards' coverage run
// (test-race-cover) replaced `make coverage` as the gate's source (#3097), so
// it selects the same tests: no -skip or -run that `make coverage` lacks.
// TEST_SKIP's quarantined tests ran under `make coverage` and count here too.
func TestCoverageRunsTheTestsCoverageRan(t *testing.T) {
	coverage := makeRecipe(t, "coverage")
	raceCover := makeRecipe(t, "test-race-cover")
	require.Contains(t, raceCover, "go test -race -covermode=atomic")
	require.Equal(t, testSelection.FindAllString(coverage, -1), testSelection.FindAllString(raceCover, -1),
		"test-race-cover and coverage select different tests")
}
