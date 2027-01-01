// Copyright (c) 2026 Jeremy Hahn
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

package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These checks hold the Makefile's local test targets to what CI runs: the
// build tags, the race package list and a time limit on actionlint.

var (
	// makeGoTestRe matches one go test command up to the shell operator that
	// ends it, in a recipe whose quoted strings are removed.
	makeGoTestRe = regexp.MustCompile(`\bgo\s+test\b[^;|&]*`)

	// makeQuotedRe matches a quoted shell string.
	makeQuotedRe = regexp.MustCompile(`"[^"]*"|'[^']*'`)

	// makeRaceDiscoverRe matches each step of the race package discovery.
	makeRaceDiscoverRe = regexp.MustCompile(`pkgs=\$\([^;]*\)`)

	// makeRaceTestRe matches the go test command of a race target.
	makeRaceTestRe = regexp.MustCompile(`go test -race [^;]*\$pkgs`)

	// makeRunPatternRe matches the single-quoted pattern of go test -run.
	makeRunPatternRe = regexp.MustCompile(`-run '([^']*)'`)

	// goTestFuncRe matches a top-level test function.
	goTestFuncRe = regexp.MustCompile(`(?m)^func (Test\w+)\(`)
)

// mixedGoTestCommands returns the targets whose go test command names both a
// .go file and a ./ package. The go command refuses the mix, so the target
// runs no test.
func mixedGoTestCommands(makefile string) []string {
	var targets []string
	for _, line := range splitMakeLogicalLines(makefile) {
		if strings.HasPrefix(strings.TrimSpace(line.Text), "#") {
			continue
		}
		for _, cmd := range makeGoTestRe.FindAllString(makeQuotedRe.ReplaceAllString(line.Text, ""), -1) {
			files, packages := 0, 0
			for _, arg := range strings.Fields(cmd) {
				switch {
				case strings.HasSuffix(arg, ".go"):
					files++
				case strings.HasPrefix(arg, "./"):
					packages++
				}
			}
			if files > 0 && packages > 0 {
				targets = append(targets, line.Target)
			}
		}
	}
	return targets
}

func TestMakeGoTestNamesPackagesOrFiles(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile"))
	require.NoError(t, err)
	require.Empty(t, mixedGoTestCommands(string(makefile)), "go test refuses a .go file beside a package")
}

func TestMixedGoTestCommands(t *testing.T) {
	const makefile = "mixed:\n" +
		"\t# go test ./pkg/a/ ./pkg/b/b_test.go\n" +
		"\tgo test -count=1 \\\n\t\t./pkg/a/... \\\n\t\t./pkg/b/b_test.go\n" +
		"packages:\n\tgo test -run '^(TestA|TestB)' ./pkg/a/... ./pkg/b/\n" +
		"files:\n\tgo test ./pkg/b/a_test.go ./pkg/b/b_test.go\n"
	require.Equal(t, []string{"mixed"}, mixedGoTestCommands(makefile))
}

// goTestLines returns the go test commands `make -n target` prints, each with
// its continuation lines.
func goTestLines(t *testing.T, target string) []string {
	t.Helper()
	var cmds []string
	joined := strings.ReplaceAll(makeDryRun(t, []string{target}), "\\\n", " ")
	for _, line := range strings.Split(joined, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "go test ") {
			cmds = append(cmds, line)
		}
	}
	return cmds
}

// TestMakeTestTargetsPassTheBuildTags: without the opa tag the port-policy
// tests of pkg/compute fail.
func TestMakeTestTargetsPassTheBuildTags(t *testing.T) {
	t.Parallel()
	tags := `-tags "` + makeExpand(t, "BUILD_TAGS") + `"`
	for target, want := range map[string]int{"test-compute": 1, "test-compute-coverage": 1, "test-bmc": 2} {
		cmds := goTestLines(t, target)
		require.Len(t, cmds, want, "go test commands of %s", target)
		for _, cmd := range cmds {
			require.Contains(t, cmd, tags, "make %s", target)
		}
	}
}

// TestMakeTestBMCRunsEveryCertificateTest: test-bmc selects the tests of
// pkg/app/bmc_cert_test.go by name, so a new one must match its pattern.
func TestMakeTestBMCRunsEveryCertificateTest(t *testing.T) {
	var pattern *regexp.Regexp
	for _, cmd := range goTestLines(t, "test-bmc") {
		if m := makeRunPatternRe.FindStringSubmatch(cmd); m != nil {
			require.Contains(t, strings.Fields(cmd), "./pkg/app/")
			pattern = regexp.MustCompile(m[1])
		}
	}
	require.NotNil(t, pattern, "make test-bmc does not select the certificate tests")

	src, err := os.ReadFile(filepath.Join(repoRoot(t), "pkg", "app", "bmc_cert_test.go"))
	require.NoError(t, err)
	tests := goTestFuncRe.FindAllStringSubmatch(string(src), -1)
	require.NotEmpty(t, tests)
	for _, m := range tests {
		require.Regexp(t, pattern, m[1], "make test-bmc does not run it")
	}
}

// TestMakeRaceRunsWhatTestRaceRuns: the local race target covers the packages,
// tags and skips of the CI gate's.
func TestMakeRaceRunsWhatTestRaceRuns(t *testing.T) {
	gate := makeDryRun(t, []string{"test-race"})
	local := makeDryRun(t, []string{"race"})

	discover := makeRaceDiscoverRe.FindAllString(gate, -1)
	require.NotEmpty(t, discover)
	require.Equal(t, discover, makeRaceDiscoverRe.FindAllString(local, -1), "package discovery")

	cmd := makeRaceTestRe.FindString(gate)
	require.NotEmpty(t, cmd)
	require.Equal(t, cmd, makeRaceTestRe.FindString(local), "go test command")
}

// writeStub writes an executable shell script.
func writeStub(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, writeExecutable(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700)) // #nosec G306 -- a script must be executable
}

// runMake runs a target at the repository root with dir first in PATH and as
// the build directory.
func runMake(t *testing.T, dir, target string, vars ...string) (string, error) {
	t.Helper()
	args := append([]string{"--no-print-directory", target, "APT_REFRESH=test", "BUILD_DIR=" + filepath.Join(dir, "out")}, vars...)
	cmd := exec.Command("make", args...)
	cmd.Dir = repoRoot(t)
	cmd.Env = append(makeEnv(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestMakeRaceReportsFailure: a failed package discovery and a failed test run
// both fail the target, although its output goes through tee.
func TestMakeRaceReportsFailure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		list     string
		test     string
		wantFail bool
	}{
		{name: "passes", list: "echo example.com/a", test: "exit 0"},
		{name: "discovery fails", list: "echo example.com/a; exit 1", test: "exit 0", wantFail: true},
		{name: "tests fail", list: "echo example.com/a", test: "exit 1", wantFail: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeStub(t, filepath.Join(dir, "go"), "case \"$1\" in\nlist) "+tc.list+" ;;\ntest) "+tc.test+" ;;\n*) echo stub ;;\nesac")
			out, err := runMake(t, dir, "race")
			if tc.wantFail {
				require.Error(t, err, out)
				require.Contains(t, out, "Race detector run FAILED")
				return
			}
			require.NoError(t, err, out)
		})
	}
}

// TestMakeLintBoundsActionlint: an actionlint that does not end fails lint.
func TestMakeLintBoundsActionlint(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		actionlint string
		limit      string
		wantFail   bool
	}{
		{name: "ends in time", actionlint: "exit 0", limit: "1m"},
		{name: "runs past the limit", actionlint: "exec sleep 20", limit: "2s", wantFail: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			actionlint := filepath.Join(dir, "actionlint")
			golangci := filepath.Join(dir, "golangci-lint")
			writeStub(t, actionlint, tc.actionlint)
			writeStub(t, golangci, "exit 0")
			out, err := runMake(t, dir, "lint", "ACTIONLINT="+actionlint, "GOLANGCI_LINT="+golangci, "ACTIONLINT_TIMEOUT="+tc.limit, "LINT_BASE=")
			if tc.wantFail {
				require.Error(t, err, out)
				require.Contains(t, out, "actionlint failed or ran longer than "+tc.limit)
				return
			}
			require.NoError(t, err, out)
		})
	}
}
