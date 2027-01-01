package arch

// Guards that every container CI starts has a memory limit (#1178).
//
// Unbounded, two toolchain containers on one runner held 36.5 GB and 32.4 GB
// and the shared runner host swapped. CI starts containers in three places,
// and each must carry a limit with swap set to the same size (so no swap):
//
//   - scripts/in-toolchain-image.sh, which every toolchain step of ci.yml's
//     image job calls: --memory and --memory-swap from IN_IMAGE_MEMORY, which
//     each such step sets, at 16g or less (20g for the vuln job and for
//     ci-template v1.81's lint-job govulncheck step, #1425);
//   - compose.yaml's integration service, which the integration legs and the
//     soak job run through `make integration-test`: mem_limit and
//     memswap_limit from the Makefile's IT_MEMORY, which those jobs set;
//   - the Makefile's run-integration-suite `docker run`.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	// toolchainScript starts every toolchain container of ci.yml.
	toolchainScript = "scripts/in-toolchain-image.sh"

	// devcontainerCompose holds the integration service the legs run.
	devcontainerCompose = "build/docker/devcontainer/compose.yaml"

	// ciMemoryCeilingMiB is the most memory a CI container may be given,
	// unless its job is in ciJobMemoryCeilingMiB.
	ciMemoryCeilingMiB = 16 * 1024

	// fakeToolchainDocker records each docker call's arguments, one call per
	// line, and swallows the checkout `docker cp` streams in.
	fakeToolchainDocker = `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_DOCKER_CALLS"
if [ "$1" = cp ]; then cat > /dev/null; fi
exit 0
`
)

// ciJobMemoryCeilingMiB raises the ceiling for the named ci.yml jobs. vuln
// runs govulncheck alone at 20g: its symbol scan reached 16.7 GB (#1425).
var ciJobMemoryCeilingMiB = map[string]int{
	"vuln": 20 * 1024,
}

// ciStepMemoryCeilingMiB raises the ceiling for one named step of one
// ci.yml job, and for no other step of that job. ci-template v1.81 puts
// govulncheck back in the lint job, on a pull request that changes a go.mod
// or go.sum; its symbol scan reached 16.7 GB (#1425), so that step alone
// takes the vuln job's 20g.
var ciStepMemoryCeilingMiB = map[[2]string]int{
	{"lint", "govulncheck (go.mod or go.sum changed, v1.81)"}: 20 * 1024,
}

// jobMemoryCeilingMiB is the ceiling for a ci.yml job's containers.
func jobMemoryCeilingMiB(jobID string) int {
	if ceiling, ok := ciJobMemoryCeilingMiB[jobID]; ok {
		return ceiling
	}
	return ciMemoryCeilingMiB
}

// stepMemoryCeilingMiB is the ceiling for one step's container: its own
// ceiling when the job and step name match exactly, else its job's.
func stepMemoryCeilingMiB(jobID, stepName string) int {
	if ceiling, ok := ciStepMemoryCeilingMiB[[2]string{jobID, stepName}]; ok {
		return ceiling
	}
	return jobMemoryCeilingMiB(jobID)
}

// memorySizePattern is a docker or compose memory size in MiB or GiB.
var memorySizePattern = regexp.MustCompile(`^([1-9][0-9]*)([mg])$`)

// CIMemoryError is one CI container launch without a valid memory limit.
type CIMemoryError struct {
	// Where names the launch: a ci.yml job and step, or a file.
	Where string
	// Reason says what is missing or wrong.
	Reason string
}

func (e *CIMemoryError) Error() string {
	return "CI memory limit: " + e.Where + ": " + e.Reason
}

type ciMemoryStep struct {
	Name string            `yaml:"name"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

type ciMemoryJob struct {
	Env   map[string]string `yaml:"env"`
	Steps []ciMemoryStep    `yaml:"steps"`
}

type ciMemoryWorkflow struct {
	Env  map[string]string      `yaml:"env"`
	Jobs map[string]ciMemoryJob `yaml:"jobs"`
}

// memorySizeMiB parses a size such as 16g or 512m into MiB.
func memorySizeMiB(size string) (int, bool) {
	m := memorySizePattern.FindStringSubmatch(size)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	if m[2] == "g" {
		n *= 1024
	}
	return n, true
}

// memoryLimitFinding reports a missing, malformed or over-ceiling size.
func memoryLimitFinding(where, variable, size string, ceilingMiB int) error {
	if size == "" {
		return &CIMemoryError{Where: where, Reason: "sets no " + variable}
	}
	mib, ok := memorySizeMiB(size)
	if !ok {
		return &CIMemoryError{Where: where, Reason: variable + " " + strconv.Quote(size) + " is not a size in m or g"}
	}
	if mib > ceilingMiB {
		return &CIMemoryError{Where: where, Reason: variable + " " + size + " is above the " + strconv.Itoa(ceilingMiB/1024) + "g ceiling"}
	}
	return nil
}

// ciMemoryFindings checks every ci.yml step that starts a CI container: a
// toolchain step must set IN_IMAGE_MEMORY, an integration step IT_MEMORY (on
// the step or its job). It fails closed when no toolchain step is found.
func ciMemoryFindings(wf ciMemoryWorkflow) []error {
	jobIDs := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)

	var findings []error
	toolchainSteps := 0
	for _, id := range jobIDs {
		job := wf.Jobs[id]
		for _, step := range job.Steps {
			where := "job " + id + ", step " + strconv.Quote(step.Name)
			launchesToolchain := strings.Contains(step.Run, toolchainScript)
			launchesIntegration := strings.Contains(step.Run, "make integration-test") || strings.Contains(step.Run, "$SOAK_TARGET")
			if launchesToolchain {
				toolchainSteps++
				if err := memoryLimitFinding(where, "IN_IMAGE_MEMORY", step.Env["IN_IMAGE_MEMORY"], stepMemoryCeilingMiB(id, step.Name)); err != nil {
					findings = append(findings, err)
				}
			}
			if launchesIntegration {
				size := step.Env["IT_MEMORY"]
				if size == "" {
					size = job.Env["IT_MEMORY"]
				}
				if err := memoryLimitFinding(where, "IT_MEMORY", size, ciMemoryCeilingMiB); err != nil {
					findings = append(findings, err)
				}
			}
			if launchesToolchain || launchesIntegration {
				if err := cgroupParentFinding(where, step, job, wf); err != nil {
					findings = append(findings, err)
				}
			}
		}
	}
	if toolchainSteps == 0 {
		findings = append(findings, &CIMemoryError{Where: ciWorkflowFile, Reason: "no step runs " + toolchainScript})
	}
	return findings
}

// clearedCgroupParentPattern matches a command line that passes an empty
// CI_CGROUP_PARENT, as in `make integration-test CI_CGROUP_PARENT=`.
var clearedCgroupParentPattern = regexp.MustCompile(`(^|\s)CI_CGROUP_PARENT=(''|""|\s|$)`)

// cgroupParentFinding reports a CI launch step that clears CI_CGROUP_PARENT.
// The launchers default it to ci.slice, so a step keeps the parent unless its
// own env, its job's or the workflow's (nearest wins), or its command line,
// sets it empty, and the container would run in system.slice, outside the
// runner host's ci.slice bound.
func cgroupParentFinding(where string, step ciMemoryStep, job ciMemoryJob, wf ciMemoryWorkflow) error {
	for _, env := range []map[string]string{step.Env, job.Env, wf.Env} {
		value, set := env["CI_CGROUP_PARENT"]
		if !set {
			continue
		}
		if value == "" {
			return &CIMemoryError{Where: where, Reason: "sets CI_CGROUP_PARENT empty, so its container has no cgroup parent"}
		}
		break
	}
	if clearedCgroupParentPattern.MatchString(step.Run) {
		return &CIMemoryError{Where: where, Reason: "passes an empty CI_CGROUP_PARENT, so its container has no cgroup parent"}
	}
	return nil
}

// composeMemoryFinding checks that the integration service bounds its memory
// and gives it no swap.
func composeMemoryFinding(memLimit, memswapLimit string) error {
	where := devcontainerCompose + " integration service"
	switch {
	case memLimit == "":
		return &CIMemoryError{Where: where, Reason: "has no mem_limit"}
	case memswapLimit != memLimit:
		return &CIMemoryError{Where: where, Reason: "memswap_limit " + strconv.Quote(memswapLimit) + " differs from mem_limit " + strconv.Quote(memLimit)}
	}
	return nil
}

// composeCgroupParent is the integration service's cgroup_parent: the
// Makefile's CI_CGROUP_PARENT, ci.slice when unset, none when set empty.
const composeCgroupParent = "${CI_CGROUP_PARENT-ci.slice}"

// composeCgroupParentFinding reports a compose integration service whose
// cgroup_parent is missing or does not come from CI_CGROUP_PARENT.
func composeCgroupParentFinding(cgroupParent string) error {
	where := devcontainerCompose + " integration service"
	switch cgroupParent {
	case composeCgroupParent:
		return nil
	case "":
		return &CIMemoryError{Where: where, Reason: "has no cgroup_parent"}
	}
	return &CIMemoryError{Where: where, Reason: "cgroup_parent " + strconv.Quote(cgroupParent) + " is not " + composeCgroupParent}
}

func readCIMemoryWorkflow(t *testing.T) ciMemoryWorkflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	var wf ciMemoryWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf
}

// runToolchainScript runs in-toolchain-image.sh against a fake docker in an
// empty directory and returns its output and the recorded docker calls.
func runToolchainScript(t *testing.T, env ...string) (string, []string, error) {
	t.Helper()
	bin, state, work := t.TempDir(), t.TempDir(), t.TempDir()
	require.NoError(t, writeExecutable(filepath.Join(bin, "docker"), []byte(fakeToolchainDocker), 0o755))
	calls := filepath.Join(state, "calls")

	cmd := exec.CommandContext(t.Context(), filepath.Join(repoRoot(t), toolchainScript), "toolchain:test", "make", "test")
	cmd.Dir = work
	cmd.Env = append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_DOCKER_CALLS=" + calls,
	}, env...)
	out, runErr := cmd.CombinedOutput()

	var recorded []string
	data, readErr := os.ReadFile(calls)
	if readErr == nil {
		recorded = strings.Split(strings.TrimSpace(string(data)), "\n")
	} else {
		require.ErrorIs(t, readErr, os.ErrNotExist)
	}
	return string(out), recorded, runErr
}

// dockerCreateCall returns the recorded `docker create` call.
func dockerCreateCall(t *testing.T, calls []string) string {
	t.Helper()
	for _, call := range calls {
		if strings.HasPrefix(call, "create ") {
			return call
		}
	}
	require.Failf(t, "no docker create", "calls: %q", calls)
	return ""
}

// TestToolchainScriptRunsAsTheCallersUID: IN_IMAGE_UID gives one leg of the
// double build (#3451) another user; the default is the image's own, and root
// and the system users are refused.
func TestToolchainScriptRunsAsTheCallersUID(t *testing.T) {
	for uid, want := range map[string]string{"": "10001:10001", "10002": "10002:10002"} {
		_, calls, err := runToolchainScript(t, "IN_IMAGE_UID="+uid)
		require.NoError(t, err)
		require.Contains(t, dockerCreateCall(t, calls), "--user "+want+" ")
	}
	for _, uid := range []string{"0", "00", "999", "-1", "10001:0", "root"} {
		out, calls, err := runToolchainScript(t, "IN_IMAGE_UID="+uid)
		require.Error(t, err, uid)
		require.Contains(t, out, "IN_IMAGE_UID must be a uid of 1000 or more")
		require.Empty(t, calls, "no container starts as %s", uid)
	}
}

func TestCIContainersHaveAMemoryLimit(t *testing.T) {
	for _, finding := range ciMemoryFindings(readCIMemoryWorkflow(t)) {
		t.Error(finding)
	}

	data, err := os.ReadFile(filepath.Join(repoRoot(t), devcontainerCompose))
	require.NoError(t, err)
	var compose struct {
		Services map[string]struct {
			MemLimit     string `yaml:"mem_limit"`
			MemswapLimit string `yaml:"memswap_limit"`
			CgroupParent string `yaml:"cgroup_parent"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal(data, &compose))
	integration, ok := compose.Services["integration"]
	require.True(t, ok, "%s has no integration service", devcontainerCompose)
	require.NoError(t, composeMemoryFinding(integration.MemLimit, integration.MemswapLimit))
	require.Equal(t, "${GO_TRUSTED_PLATFORM_IT_MEMORY:-16g}", integration.MemLimit,
		"the integration service must take the Makefile's IT_MEMORY")
	require.NoError(t, composeCgroupParentFinding(integration.CgroupParent))

	makefile, err := os.ReadFile(filepath.Join(repoRoot(t), makefilePath))
	require.NoError(t, err)
	text := string(makefile)
	require.Contains(t, text, "\nCI_CGROUP_PARENT ?= ci.slice\n",
		"the Makefile's CI_CGROUP_PARENT must default to ci.slice")
	require.Contains(t, text, "export GO_TRUSTED_PLATFORM_IT_IMAGE=$(IT_IMAGE) GO_TRUSTED_PLATFORM_IT_MEMORY=$(IT_MEMORY) CI_CGROUP_PARENT='$(CI_CGROUP_PARENT)';",
		"make integration-test must pass IT_MEMORY and CI_CGROUP_PARENT to compose")
	start := strings.Index(text, "define run-integration-suite")
	require.GreaterOrEqual(t, start, 0, "the Makefile has no run-integration-suite")
	end := strings.Index(text[start:], "endef")
	require.Positive(t, end, "run-integration-suite has no endef")
	suite := text[start : start+end]
	require.Contains(t, suite, "--memory $(IT_MEMORY) --memory-swap $(IT_MEMORY)",
		"run-integration-suite's docker run must carry the memory limit")
	require.Contains(t, suite, "$(if $(CI_CGROUP_PARENT),--cgroup-parent $(CI_CGROUP_PARENT))",
		"run-integration-suite's docker run must carry the cgroup parent")
}

func TestCIMemoryFindingsRejectEachGap(t *testing.T) {
	toolchainRun := toolchainScript + ` "$TOOLCHAIN_IMAGE" make test`
	cases := map[string]struct {
		wf     ciMemoryWorkflow
		reason string
	}{
		"toolchain step without IN_IMAGE_MEMORY": {
			wf:     ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"image": {Steps: []ciMemoryStep{{Name: "make test", Run: toolchainRun}}}}},
			reason: "sets no IN_IMAGE_MEMORY",
		},
		"toolchain step above the ceiling": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"image": {Steps: []ciMemoryStep{
				{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "17g"}},
			}}}},
			reason: "above the 16g ceiling",
		},
		"vuln step above its job ceiling": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"vuln": {Steps: []ciMemoryStep{
				{Name: "make vuln", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "21g"}},
			}}}},
			reason: "above the 20g ceiling",
		},
		"v1.81 govulncheck step above its step ceiling": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{
				{Name: "govulncheck (go.mod or go.sum changed, v1.81)", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "21g"}},
			}}}},
			reason: "above the 20g ceiling",
		},
		"v1.81 govulncheck step without IN_IMAGE_MEMORY": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{
				{Name: "govulncheck (go.mod or go.sum changed, v1.81)", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_NETWORK": "bridge"}},
			}}}},
			reason: "sets no IN_IMAGE_MEMORY",
		},
		"another lint step at the govulncheck ceiling": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{
				{Name: "make lint", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "20g"}},
			}}}},
			reason: "above the 16g ceiling",
		},
		"the govulncheck step name in another job": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"vet": {Steps: []ciMemoryStep{
				{Name: "govulncheck (go.mod or go.sum changed, v1.81)", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "20g"}},
			}}}},
			reason: "above the 16g ceiling",
		},
		"toolchain step with a malformed size": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"image": {Steps: []ciMemoryStep{
				{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "16GB"}},
			}}}},
			reason: "is not a size in m or g",
		},
		"integration job without IT_MEMORY": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{
				"image":       {Steps: []ciMemoryStep{{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "16g"}}}},
				"integration": {Steps: []ciMemoryStep{{Name: "leg", Run: "make integration-test-leg LEG=1"}}},
			}},
			reason: "sets no IT_MEMORY",
		},
		"toolchain step clearing the cgroup parent": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"image": {Steps: []ciMemoryStep{
				{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "16g", "CI_CGROUP_PARENT": ""}},
			}}}},
			reason: "sets CI_CGROUP_PARENT empty",
		},
		"workflow clearing the cgroup parent": {
			wf: ciMemoryWorkflow{Env: map[string]string{"CI_CGROUP_PARENT": ""}, Jobs: map[string]ciMemoryJob{"image": {Steps: []ciMemoryStep{
				{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "16g"}},
			}}}},
			reason: "sets CI_CGROUP_PARENT empty",
		},
		"integration leg clearing the cgroup parent on the command line": {
			wf: ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{
				"image": {Steps: []ciMemoryStep{{Name: "make test", Run: toolchainRun, Env: map[string]string{"IN_IMAGE_MEMORY": "16g"}}}},
				"integration": {Env: map[string]string{"IT_MEMORY": "16g"}, Steps: []ciMemoryStep{
					{Name: "leg", Run: "make integration-test-leg LEG=1 CI_CGROUP_PARENT= IT_LOG=leg.log"},
				}},
			}},
			reason: "passes an empty CI_CGROUP_PARENT",
		},
		"no toolchain step at all": {
			wf:     ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{"web": {Steps: []ciMemoryStep{{Name: "web", Run: "make web-test-unit"}}}}},
			reason: "no step runs " + toolchainScript,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			findings := ciMemoryFindings(tc.wf)
			require.Len(t, findings, 1)
			var memErr *CIMemoryError
			require.ErrorAs(t, findings[0], &memErr)
			require.Contains(t, memErr.Reason, tc.reason)
		})
	}
}

func TestCIMemoryFindingsAcceptBoundedSteps(t *testing.T) {
	wf := ciMemoryWorkflow{Env: map[string]string{"CI_CGROUP_PARENT": ""}, Jobs: map[string]ciMemoryJob{
		"image": {Env: map[string]string{"CI_CGROUP_PARENT": "ci.slice"}, Steps: []ciMemoryStep{
			{Name: "make test", Run: toolchainScript + " img make test", Env: map[string]string{"IN_IMAGE_MEMORY": "16g"}},
			{Name: "make fmt-check", Run: toolchainScript + " img make fmt-check", Env: map[string]string{"IN_IMAGE_MEMORY": "512m"}},
		}},
		"soak": {Env: map[string]string{"IT_MEMORY": "16g", "CI_CGROUP_PARENT": "ci-soak.slice"}, Steps: []ciMemoryStep{{Name: "soak", Run: `make "$SOAK_TARGET"`}}},
		"web":  {Steps: []ciMemoryStep{{Name: "web", Run: "make web-test-unit CI_CGROUP_PARENT="}}},
		"vuln": {Env: map[string]string{"CI_CGROUP_PARENT": "ci.slice"}, Steps: []ciMemoryStep{{Name: "make vuln", Run: toolchainScript + " img make vuln", Env: map[string]string{"IN_IMAGE_MEMORY": "20g"}}}},
		"lint": {Env: map[string]string{"CI_CGROUP_PARENT": "ci.slice"}, Steps: []ciMemoryStep{{Name: "govulncheck (go.mod or go.sum changed, v1.81)", Run: toolchainScript + " img govulncheck", Env: map[string]string{"IN_IMAGE_NETWORK": "bridge", "IN_IMAGE_MEMORY": "20g"}}}},
	}}
	require.Empty(t, ciMemoryFindings(wf))
}

func TestComposeMemoryFinding(t *testing.T) {
	require.NoError(t, composeMemoryFinding("16g", "16g"))

	var memErr *CIMemoryError
	require.ErrorAs(t, composeMemoryFinding("", ""), &memErr)
	require.Contains(t, memErr.Reason, "has no mem_limit")
	require.ErrorAs(t, composeMemoryFinding("16g", ""), &memErr)
	require.Contains(t, memErr.Reason, "differs from mem_limit")
}

func TestComposeCgroupParentFinding(t *testing.T) {
	require.NoError(t, composeCgroupParentFinding("${CI_CGROUP_PARENT-ci.slice}"))

	var memErr *CIMemoryError
	require.ErrorAs(t, composeCgroupParentFinding(""), &memErr)
	require.Contains(t, memErr.Reason, "has no cgroup_parent")
	require.ErrorAs(t, composeCgroupParentFinding("ci.slice"), &memErr)
	require.Contains(t, memErr.Reason, "is not ${CI_CGROUP_PARENT-ci.slice}")
}

func TestToolchainScriptAppliesTheDefaultLimits(t *testing.T) {
	out, calls, err := runToolchainScript(t)
	require.NoError(t, err, out)
	create := dockerCreateCall(t, calls)
	require.Contains(t, create, "--memory 8g --memory-swap 8g")
	require.Regexp(t, `--cpus [1-8] `, create, "a stage takes at most 8 CPUs on any host")
	require.Regexp(t, `--env GOMAXPROCS=[1-8] `, create)
	require.Contains(t, create, "--cgroup-parent ci.slice")
}

func TestToolchainScriptCapsTheCPUs(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		env        []string
		cpus       string
		gomaxprocs string
	}{
		"above the default cap":       {env: []string{"IN_IMAGE_CPUS=32"}, cpus: "8", gomaxprocs: "8"},
		"below the default cap":       {env: []string{"IN_IMAGE_CPUS=4"}, cpus: "4", gomaxprocs: "4"},
		"raised cap":                  {env: []string{"IN_IMAGE_CPUS=64", "IN_IMAGE_CPUS_MAX=16"}, cpus: "16", gomaxprocs: "16"},
		"lowered cap":                 {env: []string{"IN_IMAGE_CPUS=64", "IN_IMAGE_CPUS_MAX=2"}, cpus: "2", gomaxprocs: "2"},
		"GOMAXPROCS below the CPUs":   {env: []string{"IN_IMAGE_CPUS=8", "IN_IMAGE_GOMAXPROCS=3"}, cpus: "8", gomaxprocs: "3"},
		"GOMAXPROCS held to the CPUs": {env: []string{"IN_IMAGE_CPUS=4", "IN_IMAGE_GOMAXPROCS=16"}, cpus: "4", gomaxprocs: "4"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, calls, err := runToolchainScript(t, tc.env...)
			require.NoError(t, err, out)
			create := dockerCreateCall(t, calls)
			require.Contains(t, create, "--cpus "+tc.cpus+" ")
			require.Contains(t, create, "--env GOMAXPROCS="+tc.gomaxprocs+" ")
		})
	}
}

func TestToolchainScriptTakesTheCgroupParent(t *testing.T) {
	out, calls, err := runToolchainScript(t, "CI_CGROUP_PARENT=ci-heavy.slice")
	require.NoError(t, err, out)
	require.Contains(t, dockerCreateCall(t, calls), "--cgroup-parent ci-heavy.slice")

	out, calls, err = runToolchainScript(t, "CI_CGROUP_PARENT=")
	require.NoError(t, err, out)
	require.NotContains(t, dockerCreateCall(t, calls), "--cgroup-parent",
		"an empty CI_CGROUP_PARENT must pass no parent, for a host with no ci.slice")
}

func TestToolchainScriptTakesTheStepsLimits(t *testing.T) {
	out, calls, err := runToolchainScript(t, "IN_IMAGE_MEMORY=16g", "IN_IMAGE_CPUS=8", "IN_IMAGE_GOMAXPROCS=8")
	require.NoError(t, err, out)
	create := dockerCreateCall(t, calls)
	require.Contains(t, create, "--memory 16g --memory-swap 16g")
	require.Contains(t, create, "--env GOMAXPROCS=8")
	require.NotContains(t, create, "GOMEMLIMIT", "an unset IN_IMAGE_GOMEMLIMIT sets no GOMEMLIMIT")
}

func TestToolchainScriptTakesTheStepsGOMEMLIMIT(t *testing.T) {
	out, calls, err := runToolchainScript(t, "IN_IMAGE_MEMORY=20g", "IN_IMAGE_GOMEMLIMIT=18GiB")
	require.NoError(t, err, out)
	create := dockerCreateCall(t, calls)
	require.Contains(t, create, "--memory 20g --memory-swap 20g")
	require.Contains(t, create, "--env GOMEMLIMIT=18GiB")
}

// TestToolchainScriptMountsTheModuleCacheVolume pins v6 of the script: the
// toolchain image carries no module cache (trivy's secret scan refused one), so
// a network=none stage mounts it read-only from a volume keyed by go.sum, and a
// bridge stage keeps its writable cache under /gocache instead.
func TestToolchainScriptMountsTheModuleCacheVolume(t *testing.T) {
	out, calls, err := runToolchainScript(t)
	require.NoError(t, err, out)
	create := dockerCreateCall(t, calls)
	require.Regexp(t, `-v go-trusted-platform-ci-mod-[0-9a-f]{16}:/gomodcache:ro `, create)
	require.Contains(t, create, "--network none")

	out, calls, err = runToolchainScript(t, "IN_IMAGE_NETWORK=bridge")
	require.NoError(t, err, out)
	create = dockerCreateCall(t, calls)
	require.NotContains(t, create, ":/gomodcache")
	require.Contains(t, create, "GOMODCACHE=/gocache/mod")
}

func TestToolchainScriptRejectsABadLimit(t *testing.T) {
	cases := map[string]struct {
		env    string
		reason string
	}{
		"memory without a unit":      {env: "IN_IMAGE_MEMORY=16", reason: "IN_IMAGE_MEMORY must be a size"},
		"memory in gigabytes":        {env: "IN_IMAGE_MEMORY=16GB", reason: "IN_IMAGE_MEMORY must be a size"},
		"zero memory":                {env: "IN_IMAGE_MEMORY=0g", reason: "IN_IMAGE_MEMORY must be a size"},
		"zero GOMAXPROCS":            {env: "IN_IMAGE_GOMAXPROCS=0", reason: "IN_IMAGE_GOMAXPROCS must be a positive integer"},
		"word GOMAXPROCS":            {env: "IN_IMAGE_GOMAXPROCS=all", reason: "IN_IMAGE_GOMAXPROCS must be a positive integer"},
		"zero CPUs":                  {env: "IN_IMAGE_CPUS=0", reason: "IN_IMAGE_CPUS must be a positive integer"},
		"CPUs with a leading zero":   {env: "IN_IMAGE_CPUS=08", reason: "IN_IMAGE_CPUS must be a positive integer"},
		"zero CPU cap":               {env: "IN_IMAGE_CPUS_MAX=0", reason: "IN_IMAGE_CPUS_MAX must be a positive integer"},
		"word CPU cap":               {env: "IN_IMAGE_CPUS_MAX=x", reason: "IN_IMAGE_CPUS_MAX must be a positive integer"},
		"GOMEMLIMIT without a unit":  {env: "IN_IMAGE_GOMEMLIMIT=18", reason: "IN_IMAGE_GOMEMLIMIT must be a Go memory limit"},
		"GOMEMLIMIT in docker units": {env: "IN_IMAGE_GOMEMLIMIT=18g", reason: "IN_IMAGE_GOMEMLIMIT must be a Go memory limit"},
		"GOMEMLIMIT as an option":    {env: "IN_IMAGE_GOMEMLIMIT=--privileged", reason: "IN_IMAGE_GOMEMLIMIT must be a Go memory limit"},
		"cgroup parent with a space": {env: "CI_CGROUP_PARENT=ci slice", reason: "CI_CGROUP_PARENT must be a cgroup name"},
		"cgroup parent as an option": {env: "CI_CGROUP_PARENT=--privileged", reason: "CI_CGROUP_PARENT must be a cgroup name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, calls, err := runToolchainScript(t, tc.env)
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			require.Equal(t, 2, exitErr.ExitCode())
			require.Contains(t, out, tc.reason)
			require.Empty(t, calls, "no container may start with a bad limit")
		})
	}
}

// ciVulnScanStep is the ci.yml lint-job step that runs govulncheck on a pull
// request that changes a go.mod or go.sum (ci-template v1.81).
const ciVulnScanStep = "govulncheck (go.mod or go.sum changed, v1.81)"

// ciVulnScanRun is that step's command inside the toolchain image: `make vuln`
// with the whole derived tag set, which the vuln recipe takes only through
// GO_BUILD_TAGS (unset, it scans untagged code alone).
const ciVulnScanRun = `make vuln GO_BUILD_TAGS=\"\$(make -s print-build-tags)\"`

// ciVulnScanFindings reports each ci.yml step that runs govulncheck other than
// through `make vuln`, and a lint job with no ciVulnScanStep (#3140).
//
// A bare `govulncheck ./...` is a symbol scan of the whole import closure: on
// #3060 and #3100 it was killed at the step's 20g limit (exit 137), and
// measured 11.6 GiB in its largest process alone on #3060's head. `make vuln`
// scans the imported packages first (0.05 GiB measured on the same head) and
// runs the symbol scan only for an imported ID outside GOVULN_ALLOW (#940).
func ciVulnScanFindings(wf ciMemoryWorkflow) []string {
	var findings []string
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	lintStep := false
	for _, id := range ids {
		for _, step := range wf.Jobs[id].Steps {
			if id == "lint" && step.Name == ciVulnScanStep {
				lintStep = true
			}
			run := strings.TrimSpace(step.Run)
			// A toolchain step's command, not a script that names the tool.
			runsScan := strings.Contains(run, toolchainScript) && strings.Contains(run, "govulncheck")
			if runsScan || (id == "lint" && step.Name == ciVulnScanStep) {
				if !strings.Contains(run, ciVulnScanRun) || strings.Contains(run, "govulncheck") {
					findings = append(findings, "job "+id+" step "+strconv.Quote(step.Name)+" runs govulncheck other than through `make vuln` (#3140): "+run)
				}
			}
		}
	}
	if _, ok := wf.Jobs["lint"]; ok && !lintStep {
		findings = append(findings, "job lint has no step "+strconv.Quote(ciVulnScanStep))
	}
	return findings
}

// TestCIVulnScanIsBounded pins #3140: the lint job's govulncheck step runs
// `make vuln`, whose recipe scans imported packages before any symbol scan.
func TestCIVulnScanIsBounded(t *testing.T) {
	for _, finding := range ciVulnScanFindings(readCIMemoryWorkflow(t)) {
		t.Error(finding)
	}

	makefile, err := os.ReadFile(filepath.Join(repoRoot(t), makefilePath))
	require.NoError(t, err)
	text := string(makefile)
	start := strings.Index(text, "\nvuln:\n")
	require.GreaterOrEqual(t, start, 0, "the Makefile has no vuln target")
	recipe := text[start:]
	if end := strings.Index(recipe[1:], "\n\n"); end >= 0 {
		recipe = recipe[:end+1]
	}
	pkg := strings.Index(recipe, "scan $$mod package;")
	sym := strings.Index(recipe, "scan $$mod symbol;")
	require.GreaterOrEqual(t, pkg, 0, "make vuln must scan the imported packages")
	require.Greater(t, sym, pkg, "make vuln must run the symbol scan only after the package scan")
	require.Contains(t, recipe[pkg:sym], `if [ -n "$$FOUND" ]`,
		"make vuln must run the symbol scan only for an imported ID outside GOVULN_ALLOW")
}

func TestCIVulnScanFindingsRejectEachGap(t *testing.T) {
	const run = toolchainScript + ` "$TOOLCHAIN_IMAGE" `
	cases := map[string]struct {
		jobs   map[string]ciMemoryJob
		reason string
	}{
		"lint step runs a bare symbol scan": {
			jobs:   map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{{Name: ciVulnScanStep, Run: run + `"govulncheck -tags \"$(make -s print-build-tags)\" ./..."`}}}},
			reason: "other than through `make vuln`",
		},
		"another job runs govulncheck": {
			jobs: map[string]ciMemoryJob{
				"lint":  {Steps: []ciMemoryStep{{Name: ciVulnScanStep, Run: run + `"` + ciVulnScanRun + `"`}}},
				"image": {Steps: []ciMemoryStep{{Name: "scan", Run: run + "govulncheck ./..."}}},
			},
			reason: "job image step",
		},
		"lint step runs something else": {
			jobs:   map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{{Name: ciVulnScanStep, Run: run + "make lint"}}}},
			reason: "other than through `make vuln`",
		},
		"lint job lost the step": {
			jobs:   map[string]ciMemoryJob{"lint": {Steps: []ciMemoryStep{{Name: "make lint", Run: run + "make lint"}}}},
			reason: "has no step",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			findings := ciVulnScanFindings(ciMemoryWorkflow{Jobs: tc.jobs})
			require.Len(t, findings, 1)
			require.Contains(t, findings[0], tc.reason)
		})
	}
	require.Empty(t, ciVulnScanFindings(ciMemoryWorkflow{Jobs: map[string]ciMemoryJob{
		"lint": {Steps: []ciMemoryStep{{Name: ciVulnScanStep, Run: run + `"` + ciVulnScanRun + `"`}}},
	}}))
}
