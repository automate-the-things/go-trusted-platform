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
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// ci-template v1.86.0 (#3125): the affected-package selection
// (scripts/ci-affected.py) and the hosted runner's background disk release
// (scripts/ci-free-disk.sh) ship beside ci.yml. These checks hold the wiring
// that lets the selector scope lint: the scripts are present, the Makefile
// takes GO_LINT_PKGS (without it the selector always answers `full`), the
// lint job checks out the merge commit's base and runs the selector with
// that variable, and every job that starts the disk release waits for it.

// affectedStep is a workflow step, reduced to what these checks read.
type affectedStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
	With map[string]string `yaml:"with"`
}

type affectedWorkflow struct {
	Jobs map[string]struct {
		Steps []affectedStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadAffectedWorkflow(t *testing.T, root string) affectedWorkflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	var wf affectedWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf
}

// affectedStepIndex returns the index of the first step whose run script contains
// needle, or -1.
func affectedStepIndex(steps []affectedStep, needle string) int {
	for i, s := range steps {
		if strings.Contains(s.Run, needle) {
			return i
		}
	}
	return -1
}

func TestCIAffectedScriptsShip(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{"scripts/ci-affected.py", "scripts/ci-free-disk.sh"} {
		info, err := os.Stat(filepath.Join(root, rel))
		require.NoError(t, err, "%s ships beside ci.yml (ci-template v1.86.0)", rel)
		require.False(t, info.IsDir(), rel)
	}
	info, err := os.Stat(filepath.Join(root, "scripts", "ci-free-disk.sh"))
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&0o111, "ci.yml runs scripts/ci-free-disk.sh directly: it must be executable")
}

func TestMakefileLintTakesGoLintPkgs(t *testing.T) {
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	require.NoError(t, err)
	mk := string(data)
	// The test ci-affected.py's makefile_takes applies.
	require.Regexp(t, regexp.MustCompile(`(?m)^\s*(override\s+)?GO_LINT_PKGS\s*(\?|:|::)?=`), mk,
		"the Makefile declares GO_LINT_PKGS, or the selector never scopes lint")
	require.Regexp(t, regexp.MustCompile(`(?m)^\s*GO_LINT_PKGS\s*\?=\s*\./\.\.\.\s*$`), mk,
		"GO_LINT_PKGS defaults to ./..., so every run but a scoped PR lints the whole module")

	// The lint recipe hands GO_LINT_PKGS to golangci-lint and no longer a
	// fixed ./... .
	start := strings.Index(mk, "\nlint:")
	require.NotEqual(t, -1, start, "the Makefile has a lint target")
	recipe := mk[start+1:]
	if end := strings.Index(recipe, "\n\n"); end != -1 {
		recipe = recipe[:end]
	}
	var lintRun string
	for _, line := range strings.Split(recipe, "\n") {
		if strings.Contains(line, "$(GOLANGCI_LINT) run") {
			lintRun = line
		}
	}
	require.NotEmpty(t, lintRun, "the lint recipe runs golangci-lint")
	require.Contains(t, lintRun, "$(GO_LINT_PKGS)")
	require.NotContains(t, lintRun, " ./...;")
}

func TestCILintRunsAffectedSelection(t *testing.T) {
	wf := loadAffectedWorkflow(t, repoRoot(t))
	lint, ok := wf.Jobs["lint"]
	require.True(t, ok, "ci.yml has a lint job")
	steps := lint.Steps

	require.NotEmpty(t, steps)
	require.True(t, strings.HasPrefix(steps[0].Uses, "actions/checkout@"), "lint checks out first")
	require.Contains(t, steps[0].With["fetch-depth"], "2",
		"a pull request's lint checks out the merge commit's base (HEAD^1), the diff the selector reads")

	sel := affectedStepIndex(steps, "scripts/ci-affected.py select")
	require.NotEqual(t, -1, sel, "lint runs the affected-package selection")
	require.Equal(t, "affected", steps[sel].ID)
	require.Contains(t, steps[sel].Run, "--makefile-var GO_LINT_PKGS")
	require.Contains(t, steps[sel].If, "github.event_name == 'pull_request'",
		"only a pull request reads a selection; the queue, main and the nightly lint everything")

	full, scoped := -1, -1
	for i, s := range steps {
		if strings.Contains(s.Run, "make lint") {
			if strings.Contains(s.Run, "GO_LINT_PKGS=") {
				scoped = i
			} else {
				full = i
			}
		}
	}
	require.NotEqual(t, -1, full, "lint keeps the whole-module make lint")
	require.NotEqual(t, -1, scoped, "lint has the scoped make lint")
	require.Greater(t, full, sel)
	require.Greater(t, scoped, sel)
	require.Contains(t, steps[full].If, "steps.affected.outputs.scope != 'scoped'")
	require.Contains(t, steps[scoped].If, "steps.affected.outputs.scope == 'scoped'")
	require.Equal(t, "${{ steps.affected.outputs.pkgs }}", steps[scoped].Env["PKGS"])

	require.NotEqual(t, -1, affectedStepIndex(steps, "scripts/ci-affected.py contract"), "lint runs the component contract")
}

func TestCIFreeDiskStartsBeforeItWaits(t *testing.T) {
	wf := loadAffectedWorkflow(t, repoRoot(t))
	for _, id := range []string{"integration-image", "integration"} {
		job, ok := wf.Jobs[id]
		require.True(t, ok, "ci.yml has job %s", id)
		start := affectedStepIndex(job.Steps, "scripts/ci-free-disk.sh start")
		wait := affectedStepIndex(job.Steps, "scripts/ci-free-disk.sh wait")
		require.NotEqual(t, -1, start, "%s frees a hosted runner's disk in the background", id)
		require.NotEqual(t, -1, wait, "%s waits for the freed disk", id)
		require.Less(t, start, wait, "%s starts the release before it waits for it", id)
	}
	// A job that starts the release and never waits would leave the
	// deletion running under its disk-heavy steps.
	for id, job := range wf.Jobs {
		if affectedStepIndex(job.Steps, "scripts/ci-free-disk.sh start") != -1 {
			require.NotEqual(t, -1, affectedStepIndex(job.Steps, "scripts/ci-free-disk.sh wait"), "%s starts the disk release and never waits", id)
		}
	}
}
