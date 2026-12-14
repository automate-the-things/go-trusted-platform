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

// ci-template v1.86.0 (issue #3125): the affected-package selection
// (scripts/ci-affected.py v1) in the lint job, and the hosted runner's disk
// freed in the background (scripts/ci-free-disk.sh v1) in integration-image
// and integration. These tests hold the workflow, the Makefile and the
// shipped scripts to the parts this repository adopts (ci.yml's LOCAL note).

// affectedStep is the slice of a workflow step these checks read.
type affectedStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

type affectedWorkflow struct {
	Jobs map[string]struct {
		Steps []affectedStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadAffectedWorkflow(t *testing.T, b []byte) affectedWorkflow {
	t.Helper()
	var wf affectedWorkflow
	require.NoError(t, yaml.Unmarshal(b, &wf))
	return wf
}

// affectedStepIndex is the index of the first step whose run holds every part, or -1.
func affectedStepIndex(steps []affectedStep, parts ...string) int {
	for i, s := range steps {
		all := s.Run != ""
		for _, p := range parts {
			all = all && strings.Contains(s.Run, p)
		}
		if all {
			return i
		}
	}
	return -1
}

// makefileTakesRe is ci-affected.py's makefile_takes test for GO_LINT_PKGS:
// without a match the selector answers `full` on every pull request.
var makefileTakesRe = regexp.MustCompile(`(?m)^\s*(override\s+)?GO_LINT_PKGS\s*(\?|:|::)?=`)

// lintRecipeLintsPkgs reports whether the Makefile's lint recipe hands
// golangci-lint $(GO_LINT_PKGS) rather than a fixed ./...
func lintRecipeLintsPkgs(makefile string) bool {
	_, after, ok := strings.Cut(makefile, "\nlint:")
	if !ok {
		return false
	}
	recipe, _, _ := strings.Cut(after, "\n\n")
	for _, l := range strings.Split(recipe, "\n") {
		if strings.Contains(l, "$(GOLANGCI_LINT) run") {
			return strings.Contains(l, "$(GO_LINT_PKGS)") && !strings.Contains(l, " ./...")
		}
	}
	return false
}

// affectedFindings holds ci.yml's lint job to the v1.86.0 selection steps
// and integration-image and integration to the free-disk pair.
func affectedFindings(t *testing.T, ci []byte) []string {
	t.Helper()
	wf := loadAffectedWorkflow(t, ci)
	var out []string
	lint := wf.Jobs["lint"].Steps
	if len(lint) == 0 {
		return []string{"ci.yml has no lint job"}
	}
	if lint[0].With["fetch-depth"] != "${{ github.event_name == 'pull_request' && 2 || 1 }}" {
		out = append(out, "lint: checkout does not fetch the pull request's base (fetch-depth 2)")
	}
	sel := affectedStepIndex(lint, "scripts/ci-affected.py select", "--makefile-var GO_LINT_PKGS")
	full := affectedStepIndex(lint, "scripts/in-toolchain-image.sh", "make lint")
	scoped := affectedStepIndex(lint, "make lint GO_LINT_PKGS='$PKGS'")
	switch {
	case sel < 0:
		out = append(out, "lint: no affected-package selection step")
	case lint[sel].ID != "affected":
		out = append(out, "lint: the selection step's id is not affected")
	case !strings.Contains(lint[sel].If, "github.event_name == 'pull_request'"):
		out = append(out, "lint: the selection step runs off a pull request")
	}
	if full < 0 || !strings.Contains(lint[full].If, "steps.affected.outputs.scope != 'scoped'") {
		out = append(out, "lint: the full make lint does not stand down on a scoped run")
	}
	if scoped < 0 || !strings.Contains(lint[scoped].If, "steps.affected.outputs.scope == 'scoped'") ||
		lint[scoped].Env["PKGS"] != "${{ steps.affected.outputs.pkgs }}" {
		out = append(out, "lint: no scoped make lint on the selection's packages")
	}
	if sel >= 0 && ((full >= 0 && full < sel) || (scoped >= 0 && scoped < sel)) {
		out = append(out, "lint: a make lint step runs before the selection")
	}
	for _, job := range []string{"integration-image", "integration"} {
		steps := wf.Jobs[job].Steps
		start := affectedStepIndex(steps, "scripts/ci-free-disk.sh start")
		wait := affectedStepIndex(steps, "scripts/ci-free-disk.sh wait")
		if start < 0 || wait < 0 || wait < start {
			out = append(out, job+": no ci-free-disk.sh start before its wait")
		}
	}
	return out
}

func TestCIAffectedSelectionAndFreeDisk(t *testing.T) {
	root := repoRoot(t)
	require.Empty(t, affectedFindings(t, readCI(t)))

	mk, err := os.ReadFile(filepath.Join(root, "Makefile"))
	require.NoError(t, err)
	require.Regexp(t, makefileTakesRe, string(mk), "the Makefile declares no GO_LINT_PKGS: the selector answers full")
	require.True(t, lintRecipeLintsPkgs(string(mk)), "make lint does not lint $(GO_LINT_PKGS)")

	for name, header := range map[string]string{
		"ci-affected.py":  "ci-affected.py v1 (ci-template v1.86.0)",
		"ci-free-disk.sh": "ci-free-disk.sh v1 (ci-template v1.86.0)",
	} {
		path := filepath.Join(root, "scripts", name)
		fi, err := os.Stat(path)
		require.NoError(t, err, "ci.yml calls scripts/%s", name)
		require.NotZero(t, fi.Mode().Perm()&0o100, "scripts/%s is not executable", name)
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Contains(t, string(b), header, "scripts/%s is not the template's v1", name)
	}
}

// TestCIAffectedFindingsRefuse proves each check fails on the workflow it
// guards against, so a removed step cannot pass unseen.
func TestCIAffectedFindingsRefuse(t *testing.T) {
	ci := string(readCI(t))
	cases := []struct{ name, old, new, want string }{
		{"no selection", "--makefile-var GO_LINT_PKGS", "", "no affected-package selection step"},
		{"full lint always runs", " && steps.affected.outputs.scope != 'scoped' }}", " }}", "does not stand down"},
		{"no scoped lint", "make lint GO_LINT_PKGS='$PKGS'", "make lint", "no scoped make lint"},
		{"shallow checkout", "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}", "fetch-depth: 1", "fetch-depth 2"},
		{"no free-disk start", "run: scripts/ci-free-disk.sh start", "run: 'true'", "no ci-free-disk.sh start"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Contains(t, ci, tc.old)
			got := affectedFindings(t, []byte(strings.Replace(ci, tc.old, tc.new, 1)))
			require.NotEmpty(t, got)
			require.Contains(t, strings.Join(got, "\n"), tc.want)
		})
	}

	require.False(t, lintRecipeLintsPkgs("\nlint: x\n\t@if $(GOLANGCI_LINT) run --timeout=1m ./...; then \\\n"))
	require.True(t, lintRecipeLintsPkgs("\nlint: x\n\t@if $(GOLANGCI_LINT) run --timeout=1m $(GO_LINT_PKGS); then \\\n"))
	require.NotRegexp(t, makefileTakesRe, "# GO_LINT_PKGS is not set\n")
}
