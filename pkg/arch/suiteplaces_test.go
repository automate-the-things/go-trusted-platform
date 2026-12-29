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
	"fmt"
	"go/build"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// This file holds the rule that every test suite has a place: a run of the
// merge queue, a run of the nightly, or suitesOutside, the list of the suites
// that run in neither, each with its reason (#4110).
//
// A Go suite is judged file by file, because a build tag no run sets hides a
// file whose package does run. testreach_test.go holds the coarser rule on
// packages.

// suitesOutside names each suite no merge-queue and no nightly run holds, with
// the reason. A key is a path or a path.Match pattern. An entry no such suite
// matches is stale and fails the check.
var suitesOutside = map[string]string{
	"cmd/yamlchk_test.go": "holds no test: a hand tool that prints the network section of a configuration file",

	"pkg/api/daemon/iam_*_stub_test.go":              "needs a build without the iam tag, which no shipped binary uses",
	"pkg/app/backends/luks_integration_test.go":      "needs root and a loop device",
	"pkg/cli/commands/kms/key_extended_test.go":      "does not compile: it tests parsers the KMS commands no longer have and the commands of the key_safety tag",
	"pkg/cli/commands/kms/key_safety_test.go":        "does not compile: the KMS client has none of the methods its key_safety tag expects",
	"pkg/compute/*/cloud_integration_test.go":        "launches billed instances in a real cloud account, which only its make target names",
	"pkg/compute/aws/floci_integration_test.go":      "needs the Floci cloud emulator, a container only its make target starts",
	"pkg/sdn/gateway/commands/*_netns_test.go":       "needs root and CAP_NET_ADMIN to make network namespaces",
	"pkg/sdn/ovs/integration_test.go":                "needs root and an Open vSwitch database socket",
	"pkg/webservice/v1/test/*_test.go":               "drives a whole web service on a TPM simulator and rewrites its own configuration; not green yet",
	"test/integration/*/run-tests.sh":                "a hand wrapper: it starts the Go suite of its directory, which is judged on its own",
	"test/integration/diskimage/*eventlog*_test.go":  "needs a signed measurement manifest and a recorded boot of real hardware",
	"test/integration/nat64/*_test.go":               "needs a virtual machine image that only its make target builds",
	"test/integration/sdn/nat64_*_test.go":           "runs inside the virtual machine of the nat64 suite, which only its make target builds",
	"test/integration/sdn/topology/*_test.go":        "needs a multi-node network that only its make target starts",
	"test/integration/secureboot/hardware/*_test.go": "reads the TPM and firmware of a real node and is run there by hand",
}

// goRun is one run of Go tests: a make target a workflow calls, the build tags
// it sets, and the directories whose tests it holds.
type goRun struct {
	// target is the make target.
	target string

	// recipe is text the target's recipe must hold, so a target that keeps its
	// name and loses its run no longer counts.
	recipe string

	// tags are the build tags of the run.
	tags []string

	// arch is the GOARCH the run builds for, amd64 when empty.
	arch string

	// holds reports whether the run tests the package in a directory.
	holds func(dir string) bool
}

// scriptRun is one run of suites that are not Go: a make target a workflow
// calls, the text its recipe must hold, and the suites that text runs.
type scriptRun struct {
	target string
	recipe string
	suites *regexp.Regexp
}

// scriptRuns are the runs of the shell, Python and JavaScript suites.
var scriptRuns = []scriptRun{
	{"test-scripts", "scripts/template-suites.sh", regexp.MustCompile(`^testdata/[^/]*-tests\.py$`)},
	{"test-scripts", "scripts/repro-compare_test.sh", regexp.MustCompile(`^scripts/repro-compare_test\.sh$`)},
	{"test-webui", "scripts/build-webui_test.sh", regexp.MustCompile(`^(scripts/build-webui_test\.sh|pkg/webserver/embed/embed_web_test\.go)$`)},
	{"check-devcontainer-goproxy", "scripts/devcontainer-goproxy-test.sh", regexp.MustCompile(`^scripts/devcontainer-goproxy-test\.sh$`)},
	{"test-sdk-js", "npm test", regexp.MustCompile(`^sdk/javascript/src/.*\.(test|spec)\.ts$`)},
}

// scriptSuiteRe matches the name of a suite that is not Go.
var scriptSuiteRe = regexp.MustCompile(`([._-](test|tests|spec)\.(sh|bash|py|js|mjs|cjs|ts|tsx)|\.bats)$|^test_[^/]*\.(py|sh)$`)

// eventNameRe captures the event an `if:` compares github.event_name with.
var eventNameRe = regexp.MustCompile(`github\.event_name\s*==\s*'(\w+)'`)

// gateEvents are the triggers of the two places a suite can run in: the merge
// queue and the nightly.
var gateEvents = []string{"merge_group", "schedule"}

// gateWorkflow is the part of a workflow that says when its commands run.
type gateWorkflow struct {
	On   yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		If    string `yaml:"if"`
		Steps []struct {
			If  string `yaml:"if"`
			Run string `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// skipsGate reports whether a condition lets its job or step run only on
// events that are neither the merge queue nor the nightly.
func skipsGate(condition string) bool {
	events := eventNameRe.FindAllStringSubmatch(condition, -1)
	return len(events) > 0 && !slices.ContainsFunc(events, func(m []string) bool {
		return slices.Contains(gateEvents, m[1])
	})
}

// gateTargets returns the make targets the workflow text runs in the merge
// queue or the nightly; none when it has neither trigger.
func gateTargets(workflow []byte) (map[string]bool, error) {
	var wf gateWorkflow
	if err := yaml.Unmarshal(workflow, &wf); err != nil {
		return nil, fmt.Errorf("parse workflow: %w", err)
	}
	targets := map[string]bool{}
	if !slices.ContainsFunc(wf.On.Content, func(n *yaml.Node) bool { return slices.Contains(gateEvents, n.Value) }) {
		return targets, nil
	}
	for _, job := range wf.Jobs {
		if skipsGate(job.If) {
			continue
		}
		for _, step := range job.Steps {
			if skipsGate(step.If) {
				continue
			}
			commands := shellCommentRe.ReplaceAllString(strings.ReplaceAll(step.Run, "\\\n", " "), "")
			for _, call := range makeInvocationRe.FindAllStringSubmatch(commands, -1) {
				for _, word := range strings.Fields(call[1]) {
					if !strings.ContainsAny(word, "=$") && !strings.HasPrefix(word, "-") {
						targets[strings.Trim(word, `"'`)] = true
					}
				}
			}
		}
	}
	return targets, nil
}

// makeRule returns the prerequisites and the recipe of a target in Makefile
// text, joined over every rule that names it; ok is false when none does.
func makeRule(makefile, target string) (prerequisites []string, recipe string, ok bool) {
	head := regexp.MustCompile(`^` + regexp.QuoteMeta(target) + `\s*:([^=]*)$`)
	lines := strings.Split(makefile, "\n")
	for i, line := range lines {
		m := head.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ok = true
		names, _, _ := strings.Cut(m[1], "#")
		prerequisites = append(prerequisites, strings.Fields(names)...)
		for _, next := range lines[i+1:] {
			if !strings.HasPrefix(next, "\t") {
				break
			}
			if !strings.HasPrefix(strings.TrimLeft(next, "\t@ "), "#") {
				recipe += next + "\n"
			}
		}
	}
	return prerequisites, recipe, ok
}

// withPrerequisites adds to targets every target they build first.
func withPrerequisites(makefile string, targets map[string]bool) map[string]bool {
	all := maps.Clone(targets)
	queue := slices.Collect(maps.Keys(targets))
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		names, _, _ := makeRule(makefile, next)
		for _, name := range names {
			if !all[name] {
				all[name] = true
				queue = append(queue, name)
			}
		}
	}
	return all
}

// inDirs returns a goRun.holds for go package patterns: a directory, or a
// directory and everything below it when the pattern ends in "/...".
func inDirs(patterns []string) func(string) bool {
	return func(dir string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			pattern = strings.TrimPrefix(pattern, "./")
			if tree, ok := strings.CutSuffix(pattern, "/..."); ok {
				return dir == tree || strings.HasPrefix(dir, tree+"/")
			}
			return dir == strings.TrimSuffix(pattern, "/")
		})
	}
}

// suitePlaces is what the check judges a suite against.
type suitePlaces struct {
	root       string
	goRuns     []goRun
	scriptRuns []scriptRun
	outside    map[string]string
}

// runProblems returns one line per run that no merge-queue or nightly job
// starts, or whose recipe no longer holds it.
func (p suitePlaces) runProblems(makefile string, targets map[string]bool) []string {
	var problems []string
	check := func(target, recipe string) {
		_, body, ok := makeRule(makefile, target)
		switch {
		case !ok:
			problems = append(problems, target+": the Makefile has no such target")
		case !targets[target]:
			problems = append(problems, target+": no merge-queue and no nightly job runs it")
		case !strings.Contains(body, recipe):
			problems = append(problems, fmt.Sprintf("%s: its recipe no longer holds %q", target, recipe))
		}
	}
	for _, run := range p.goRuns {
		check(run.target, run.recipe)
	}
	for _, run := range p.scriptRuns {
		check(run.target, run.recipe)
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

// placed reports whether a run holds the suite at the slash-separated path.
func (p suitePlaces) placed(suite string) (bool, error) {
	if slices.ContainsFunc(p.scriptRuns, func(run scriptRun) bool { return run.suites.MatchString(suite) }) {
		return true, nil
	}
	if !strings.HasSuffix(suite, "_test.go") {
		return false, nil
	}
	dir := path.Dir(suite)
	for _, run := range p.goRuns {
		if !run.holds(dir) {
			continue
		}
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", true
		if run.arch != "" {
			ctx.GOARCH, ctx.CgoEnabled = run.arch, false
		}
		ctx.BuildTags = run.tags
		built, err := ctx.MatchFile(filepath.Join(p.root, filepath.FromSlash(dir)), path.Base(suite))
		if err != nil {
			return false, fmt.Errorf("match %s against %s: %w", suite, run.target, err)
		}
		if built {
			return true, nil
		}
	}
	return false, nil
}

// suiteProblems returns one line per suite that has no place, and one per
// entry of the outside list that is stale or gives no reason.
func (p suitePlaces) suiteProblems(suites []string) ([]string, error) {
	var problems []string
	used := map[string]bool{}
	for _, suite := range suites {
		placed, err := p.placed(suite)
		if err != nil {
			return nil, err
		}
		if placed {
			continue
		}
		listed := false
		for pattern := range p.outside {
			ok, err := path.Match(pattern, suite)
			if err != nil {
				return nil, fmt.Errorf("the outside list entry %q: %w", pattern, err)
			}
			if ok {
				used[pattern], listed = true, true
			}
		}
		if !listed {
			problems = append(problems, suite+": in no merge-queue run, in no nightly run and not in suitesOutside")
		}
	}
	for pattern, reason := range p.outside {
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, pattern+": is listed in suitesOutside without a reason")
		}
		if !used[pattern] {
			problems = append(problems, pattern+": is stale in suitesOutside: no suite without a run matches it")
		}
	}
	slices.Sort(problems)
	return problems, nil
}

// findSuites lists every test suite of the repository, slash-separated. It
// leaves out what the go command and git ignore, and the directories builds
// write to.
func findSuites(root string) ([]string, error) {
	var suites []string
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		name := d.Name()
		if d.IsDir() {
			if rel == "." || rel == "testdata" {
				return nil
			}
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
				slices.Contains([]string{"testdata", "node_modules", "vendor"}, name) ||
				slices.Contains([]string{"bin", "work", "coverage", "dist"}, rel) {
				return filepath.SkipDir
			}
			return nil
		}
		// The integration runner has a suite's name and is the thing that
		// starts the suites.
		if strings.HasSuffix(name, "_test.go") || scriptSuiteRe.MatchString(name) && rel != integrationRunnerPath {
			suites = append(suites, rel)
		}
		return nil
	})
	return suites, err
}

// loadSuitePlaces reads the runs from the Makefile and the integration runner.
func loadSuitePlaces(t *testing.T) (suitePlaces, string) {
	t.Helper()
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, makefilePath))
	require.NoError(t, err)
	makefile := string(data)
	list := func(name string) []string {
		value, _, ok := makeVarAt(makefile, name)
		require.True(t, ok, "the Makefile defines no %s", name)
		return strings.Fields(value)
	}
	expression := func(name string) *regexp.Regexp {
		re, err := regexp.Compile(strings.Join(list(name), " "))
		require.NoError(t, err, name)
		return re
	}

	base := printBuildTags(t)
	without := func(tag string) []string {
		require.Contains(t, base, tag)
		return slices.DeleteFunc(slices.Clone(base), func(s string) bool { return s == tag })
	}
	with := func(extra ...string) []string { return slices.Concat(base, extra) }

	modFile, err := os.ReadFile(filepath.Join(root, "go.mod"))
	require.NoError(t, err)
	module := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindSubmatch(modFile)
	require.NotNil(t, module, "go.mod has no module line")
	excluded, raceExcluded := expression("TEST_EXCLUDE"), expression("RACE_EXCLUDE")
	discovered := inDirs([]string{"./pkg/...", "./cmd/...", "./internal/..."})
	named := inDirs(list("TEST_UNIT_PKGS"))
	unit := func(dir string) bool {
		pkg := string(module[1]) + "/" + dir
		return named(dir) || discovered(dir) && !excluded.MatchString(pkg) && !raceExcluded.MatchString(pkg)
	}

	runner, err := os.ReadFile(filepath.Join(root, integrationRunnerPath))
	require.NoError(t, err)
	table := parseFeatureTable(string(runner))
	legs, err := runIntegrationRunner(t, "legs")
	require.NoError(t, err, legs)
	var legPackages []string
	for _, line := range strings.Split(strings.TrimSpace(legs), "\n")[1:] {
		for _, target := range strings.Fields(line)[1:] {
			require.NotEmpty(t, table[target], "leg target %s has no packages", target)
			legPackages = append(legPackages, table[target]...)
		}
	}
	require.NotEmpty(t, legPackages, legs)
	integration := with(slices.Concat([]string{"integration"}, list("INTEGRATION_CODEC_TAGS"), list("INTEGRATION_VECTOR_TAGS"))...)

	return suitePlaces{
		root: root,
		goRuns: []goRun{
			{target: "test-race", recipe: "$(RACE_PKGS_DISCOVER)", tags: base, holds: unit},
			{target: "test-noopa", recipe: "$(call REPEAT_TEST,opa)", tags: without("opa"), holds: unit},
			{target: "test-nokubernetes", recipe: "$(call REPEAT_TEST,kubernetes)", tags: without("kubernetes"), holds: unit},
			{target: "test-nonbd", recipe: "$(call REPEAT_TEST,nbd)", tags: without("nbd"), holds: unit},
			{target: "test-fips", recipe: "$(MAKE) --no-print-directory test WITH_FIPS=1", tags: printBuildTags(t, "WITH_FIPS=1"), holds: unit},
			{target: "test-tagged", recipe: "$(TAGGED_PKGS)", tags: with(list("TAGGED_TAGS")...), holds: inDirs(list("TAGGED_PKGS"))},
			{target: "test-kube-reader", recipe: "cd kubernetes && ", holds: inDirs([]string{"./kubernetes/..."})},
			{target: "test-sdk-go", recipe: "cd sdk/go && ", tags: base, holds: inDirs([]string{"./sdk/go/..."})},
			{target: "integration-test-leg", tags: integration, holds: inDirs(legPackages)},
			{target: "integration-test-diskimage-only", recipe: "$(call run-integration-suite,diskimage,", tags: integration, holds: inDirs(table["diskimage"])},
			{
				target: "integration-test-diskimage-userspace", recipe: "./test/integration/diskimage/userspace/",
				tags: with("integration"), arch: "arm64", holds: inDirs(table["diskimage-userspace"]),
			},
		},
		scriptRuns: scriptRuns,
		outside:    outsideWithLegs(t, table),
	}, makefile
}

// outsideWithLegs adds to suitesOutside the packages of each target the
// integration runner records as outside every leg, with the runner's reason,
// so a reason is written in one place. A target whose packages a run holds
// whole is left out: it is another slice of the same files.
func outsideWithLegs(t *testing.T, table map[string][]string) map[string]string {
	t.Helper()
	out := maps.Clone(suitesOutside)
	listing, err := runIntegrationRunner(t, "outside-legs")
	require.NoError(t, err, listing)
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n") {
		target, reason, _ := strings.Cut(line, " ")
		require.NotEmpty(t, table[target], "outside-legs target %s has no packages", target)
		if slices.Contains([]string{"diskimage", "diskimage-userspace", "testenv-enrollment", "nat64", "sdn-topology"}, target) {
			continue
		}
		for _, pattern := range table[target] {
			pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, "./"), "/")
			if tree, ok := strings.CutSuffix(pattern, "/..."); ok {
				pattern = tree
			}
			out[pattern+"/*_test.go"] = reason
		}
	}
	return out
}

// loadGateTargets returns every make target the merge queue or the nightly
// runs, with the targets those build first.
func loadGateTargets(t *testing.T, root, makefile string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, workflowsDir, "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	targets := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		found, err := gateTargets(data)
		require.NoError(t, err, file)
		maps.Copy(targets, found)
	}
	return withPrerequisites(makefile, targets)
}

// TestEverySuiteHasAPlace fails on a test suite that runs in no merge-queue
// job, in no nightly job, and is not on the list with its reason (#4110).
func TestEverySuiteHasAPlace(t *testing.T) {
	places, makefile := loadSuitePlaces(t)
	require.Empty(t, places.runProblems(makefile, loadGateTargets(t, places.root, makefile)),
		"a run that suites are placed in does not run")

	suites, err := findSuites(places.root)
	require.NoError(t, err)
	require.Greater(t, len(suites), 1000, "the walk lost most of the suites")
	problems, err := places.suiteProblems(suites)
	require.NoError(t, err)
	require.Empty(t, problems, "place each suite in a run, or list it in suitesOutside with its reason:\n%s", strings.Join(problems, "\n"))
}

// placesFixture is a repository with one run and the given files.
func placesFixture(t *testing.T, outside map[string]string, files map[string]string) suitePlaces {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, []byte(body), 0o600))
	}
	return suitePlaces{
		root:       root,
		goRuns:     []goRun{{target: "unit", recipe: "go test", tags: []string{"on"}, holds: inDirs([]string{"./pkg/..."})}},
		scriptRuns: []scriptRun{{"scripts", "run.sh", regexp.MustCompile(`^scripts/known_test\.sh$`)}},
		outside:    outside,
	}
}

// TestSuiteProblemsNamesASuiteWithoutAPlace proves the check fails on each kind
// of suite in none of the three places, and on a bad list entry.
func TestSuiteProblemsNamesASuiteWithoutAPlace(t *testing.T) {
	const noPlace = ": in no merge-queue run, in no nightly run and not in suitesOutside"
	for _, c := range []struct {
		name    string
		outside map[string]string
		files   map[string]string
		want    []string
	}{
		{"a file the run builds", nil, map[string]string{"pkg/a/a_test.go": "package a\n"}, nil},
		{"a file behind a tag the run sets", nil, map[string]string{"pkg/a/a_test.go": "//go:build on\n\npackage a\n"}, nil},
		{
			"a file behind a tag no run sets", nil,
			map[string]string{"pkg/a/a_test.go": "//go:build off\n\npackage a\n"},
			[]string{"pkg/a/a_test.go" + noPlace},
		},
		{
			"a package outside every run", nil, map[string]string{"tools/a_test.go": "package a\n"},
			[]string{"tools/a_test.go" + noPlace},
		},
		{"a script a run names", nil, map[string]string{"scripts/known_test.sh": ""}, nil},
		{
			"scripts no run names", nil,
			map[string]string{"scripts/new_test.sh": "", "tools/a-tests.py": "", "tools/test_b.py": "", "web/c.test.ts": "", "web/d.bats": ""},
			[]string{
				"scripts/new_test.sh" + noPlace, "tools/a-tests.py" + noPlace, "tools/test_b.py" + noPlace,
				"web/c.test.ts" + noPlace, "web/d.bats" + noPlace,
			},
		},
		{
			"a listed suite", map[string]string{"tools/*_test.go": "needs a printer"},
			map[string]string{"tools/a_test.go": "package a\n"}, nil,
		},
		{
			"a list entry without a reason", map[string]string{"tools/a_test.go": " "},
			map[string]string{"tools/a_test.go": "package a\n"},
			[]string{"tools/a_test.go: is listed in suitesOutside without a reason"},
		},
		{
			"a list entry for a suite that runs", map[string]string{"pkg/a/a_test.go": "needs a printer"},
			map[string]string{"pkg/a/a_test.go": "package a\n"},
			[]string{"pkg/a/a_test.go: is stale in suitesOutside: no suite without a run matches it"},
		},
		{
			"ignored directories", nil,
			map[string]string{"pkg/a/testdata/x_test.go": "package x\n", "node_modules/m/a.test.ts": "", ".cache/a_test.go": "package a\n"},
			nil,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			places := placesFixture(t, c.outside, c.files)
			suites, err := findSuites(places.root)
			require.NoError(t, err)
			problems, err := places.suiteProblems(suites)
			require.NoError(t, err)
			require.Equal(t, c.want, problems)
		})
	}
}

// TestSuiteProblemsRefusesWhatItCannotRead proves an unreadable suite and a
// malformed list pattern are errors, not suites with a place.
func TestSuiteProblemsRefusesWhatItCannotRead(t *testing.T) {
	places := placesFixture(t, nil, nil)
	_, err := places.suiteProblems([]string{"pkg/a/missing_test.go"})
	require.ErrorIs(t, err, fs.ErrNotExist)

	places.outside = map[string]string{"[": "a reason"}
	_, err = places.suiteProblems([]string{"tools/a_test.sh"})
	require.ErrorIs(t, err, path.ErrBadPattern)

	_, err = findSuites(filepath.Join(places.root, "missing"))
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// TestGateTargetsCountsOnlyTheMergeQueueAndTheNightly proves a make call
// places a suite only where one of the two triggers runs it.
func TestGateTargetsCountsOnlyTheMergeQueueAndTheNightly(t *testing.T) {
	workflow := func(on, jobIf, stepIf, run string) string {
		return "on:\n  " + on + ":\njobs:\n  a:\n    if: " + jobIf + "\n    steps:\n      - if: " + stepIf + "\n        run: |\n          " + run + "\n"
	}
	for _, c := range []struct {
		name string
		text string
		want bool
	}{
		{"merge queue", workflow("merge_group", "always()", "always()", "make unit SHARD=0"), true},
		{"nightly", workflow("schedule", "always()", "always()", "make -s other unit"), true},
		{"pull request only", workflow("pull_request", "always()", "always()", "make unit"), false},
		{"by hand only", workflow("workflow_dispatch", "always()", "always()", "make unit"), false},
		{"job for another event", workflow("merge_group", "github.event_name == 'pull_request'", "always()", "make unit"), false},
		{"step for another event", workflow("merge_group", "always()", "github.event_name == 'push'", "make unit"), false},
		{"job for the merge queue among others", workflow("merge_group", "github.event_name == 'push' || github.event_name == 'merge_group'", "always()", "make unit"), true},
		{"a comment", workflow("merge_group", "always()", "always()", "# make unit"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			targets, err := gateTargets([]byte(c.text))
			require.NoError(t, err)
			require.Equal(t, c.want, targets["unit"])
		})
	}
	_, err := gateTargets([]byte("on: [\n"))
	require.Error(t, err)
}

// TestRunProblemsNamesARunThatDoesNotRun proves a run counts only while a gate
// calls its target and the target's recipe still holds it.
func TestRunProblemsNamesARunThatDoesNotRun(t *testing.T) {
	const makefile = "all: unit scripts\n\nunit: ## tests\n\tgo test ./...\n\nscripts:\n\t./run.sh\n"
	places := placesFixture(t, nil, nil)
	require.Empty(t, places.runProblems(makefile, withPrerequisites(makefile, map[string]bool{"all": true})))
	for _, c := range []struct {
		name     string
		makefile string
		targets  []string
		want     string
	}{
		{"no gate calls it", makefile, []string{"unit"}, "scripts: no merge-queue and no nightly job runs it"},
		{"the target is gone", strings.Replace(makefile, "\nunit:", "\nunits:", 1), []string{"unit", "scripts"}, "unit: the Makefile has no such target"},
		{"the recipe is a comment", strings.Replace(makefile, "\t./run.sh", "\t@# ./run.sh", 1), []string{"unit", "scripts"}, `scripts: its recipe no longer holds "run.sh"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			targets := map[string]bool{}
			for _, target := range c.targets {
				targets[target] = true
			}
			require.Equal(t, []string{c.want}, places.runProblems(c.makefile, targets))
		})
	}
}
