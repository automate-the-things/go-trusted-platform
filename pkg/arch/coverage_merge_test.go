package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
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
	cmd := exec.Command("make", append([]string{"-s", "--no-print-directory", target}, vars...)...)
	cmd.Dir = repoRoot(t)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "MAKEFLAGS=") && !strings.HasPrefix(kv, "MAKEOVERRIDES=") && !strings.HasPrefix(kv, "MFLAGS=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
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
