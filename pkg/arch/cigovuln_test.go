package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// A CI step that runs govulncheck runs it through `make vuln`, never as a bare
// `govulncheck ./...` (#3140). The bare command is a symbol scan of the whole
// module: it builds SSA and a call graph for the full import closure, which
// reached 16.7 GB (#1425) and was OOM-killed (exit 137) at the lint job's 20g
// container limit on pull requests that change go.mod (#3060, #3100). `make
// vuln` scans imported packages first (no SSA, well under 1 GiB) and runs the
// symbol scan only for an imported ID outside GOVULN_ALLOW (#940), so the
// step's peak memory is bounded by the package scan in the common case.

// bareGovulncheck matches a govulncheck invocation in a step's run script:
// the command followed by a flag or a package pattern, so prose that names
// it (an echo, a comment) is not one.
var bareGovulncheck = regexp.MustCompile(`(^|[\s"'/;&|(])govulncheck\s+(-|\./)`)

// ciGovulncheckWorkflows are the workflows whose steps are checked.
var ciGovulncheckWorkflows = []string{
	".github/workflows/ci.yml",
	".github/workflows/scans.yml",
}

// ciGovulncheckFindings names every step of wf that runs govulncheck directly
// instead of through `make vuln`.
func ciGovulncheckFindings(file string, wf ciMemoryWorkflow) []error {
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var findings []error
	for _, id := range ids {
		for _, step := range wf.Jobs[id].Steps {
			for _, line := range strings.Split(step.Run, "\n") {
				code, _, _ := strings.Cut(line, "#")
				if bareGovulncheck.MatchString(code) {
					findings = append(findings, &CIMemoryError{
						Where:  file + ": job " + id + ", step " + strconv.Quote(step.Name),
						Reason: "runs govulncheck directly; run `make vuln`, whose package scan bounds the step's memory (#3140)",
					})
					break
				}
			}
		}
	}
	return findings
}

func readGovulncheckWorkflow(t *testing.T, file string) ciMemoryWorkflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), file))
	require.NoError(t, err)
	var wf ciMemoryWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf
}

func TestCIRunsGovulncheckThroughMakeVuln(t *testing.T) {
	for _, file := range ciGovulncheckWorkflows {
		for _, finding := range ciGovulncheckFindings(file, readGovulncheckWorkflow(t, file)) {
			t.Error(finding)
		}
	}

	// The lint job's step that runs on a go.mod change is the one #3140 saw
	// killed: it runs `make vuln` with a GOMEMLIMIT under its container limit.
	wf := readGovulncheckWorkflow(t, ciWorkflowFile)
	var found bool
	for _, step := range wf.Jobs["lint"].Steps {
		if !strings.HasPrefix(step.Name, "govulncheck (go.mod or go.sum changed") {
			continue
		}
		found = true
		require.Contains(t, step.Run, toolchainScript+` "$TOOLCHAIN_IMAGE" make vuln`,
			"the lint job's govulncheck step must run make vuln in the toolchain image")
		limit, ok := memorySizeMiB(step.Env["IN_IMAGE_MEMORY"])
		require.True(t, ok, "the step's IN_IMAGE_MEMORY is not a size")
		soft := step.Env["IN_IMAGE_GOMEMLIMIT"]
		require.Regexp(t, `^[0-9]+GiB$`, soft, "the step must set IN_IMAGE_GOMEMLIMIT in GiB")
		gib, err := strconv.Atoi(strings.TrimSuffix(soft, "GiB"))
		require.NoError(t, err)
		require.Less(t, gib*1024, limit, "IN_IMAGE_GOMEMLIMIT must sit under IN_IMAGE_MEMORY")
	}
	require.True(t, found, "the lint job has no govulncheck step")

	// make vuln scans imported packages before it ever runs a symbol scan.
	makefile, err := os.ReadFile(filepath.Join(repoRoot(t), makefilePath))
	require.NoError(t, err)
	text := string(makefile)
	start := strings.Index(text, "\nvuln:\n")
	require.GreaterOrEqual(t, start, 0, "the Makefile has no vuln target")
	body := text[start:]
	if end := strings.Index(body[1:], "\n\n"); end > 0 {
		body = body[:end+1]
	}
	pkg := strings.Index(body, "scan $$mod package")
	sym := strings.Index(body, "scan $$mod symbol")
	require.GreaterOrEqual(t, pkg, 0, "make vuln must scan imported packages")
	require.Greater(t, sym, pkg, "make vuln must scan packages before symbols")
}

func TestCIGovulncheckFindingsRejectABareScan(t *testing.T) {
	wf := ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{
		"lint": {Steps: []ciMemoryStep{
			{Name: "bare", Run: toolchainScript + ` "$TOOLCHAIN_IMAGE" "govulncheck -tags \"x\" ./..."`},
			{Name: "make", Run: toolchainScript + ` "$TOOLCHAIN_IMAGE" make vuln`},
			{Name: "comment", Run: "# govulncheck runs in make vuln\nmake vuln"},
			{Name: "path", Run: "$HOME/go/bin/govulncheck ./..."},
			{Name: "install", Run: "make install-govulncheck"},
			{Name: "echo", Run: `echo "::warning::go.mod changes are unknown and govulncheck runs"`},
		}},
	}}
	findings := ciGovulncheckFindings("ci.yml", wf)
	require.Len(t, findings, 2)
	require.Contains(t, findings[0].Error(), `step "bare"`)
	require.Contains(t, findings[1].Error(), `step "path"`)
}
