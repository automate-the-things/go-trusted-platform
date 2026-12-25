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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	// integrationRunnerPath is the suite runner, repo-relative. Its `legs`
	// argument prints ALL_TARGETS (with compute) and then every leg.
	integrationRunnerPath = "build/docker/devcontainer/" + integrationRunner

	// integrationJobID is the ci.yml job that runs one matrix entry per leg.
	integrationJobID = "integration"
)

// IntegrationLegError reports one way the integration legs fail to split the
// suite (#1119): a target in no leg or in two, a leg target `all` does not
// run, an empty or misnumbered leg, or a ci.yml matrix that does not run
// exactly the runner's legs.
type IntegrationLegError struct {
	// Leg is the leg the finding is about ("leg-<n>"), or "" for the suite.
	Leg string

	// Reason says what is wrong and what fixes it.
	Reason string
}

func (e *IntegrationLegError) Error() string {
	if e.Leg == "" {
		return "integration legs: " + e.Reason
	}
	return "integration legs: " + e.Leg + ": " + e.Reason
}

// integrationLegFindings checks the runner's `legs` listing against the ci.yml
// matrix. The listing's first line is `all <target>...`, every later line
// `leg-<n> <target>...`, n counting up from 1. Every `all` target must be in
// exactly one leg, every leg target in `all`, and the matrix must be 1..N.
func integrationLegFindings(listing string, matrix []int) []*IntegrationLegError {
	lines := strings.Split(strings.TrimSpace(listing), "\n")
	allFields := strings.Fields(lines[0])
	if len(allFields) == 0 || allFields[0] != "all" {
		return []*IntegrationLegError{{Reason: fmt.Sprintf("the listing does not start with the `all` line: %q", lines[0])}}
	}

	var findings []*IntegrationLegError
	legOf := map[string]string{}
	for _, target := range allFields[1:] {
		legOf[target] = ""
	}

	legs := lines[1:]
	for i, line := range legs {
		fields := strings.Fields(line)
		want := fmt.Sprintf("leg-%d", i+1)
		if len(fields) == 0 || fields[0] != want {
			findings = append(findings, &IntegrationLegError{Leg: want, Reason: fmt.Sprintf("line %q is not %s; the legs count up from 1", line, want)})
			continue
		}
		if len(fields) == 1 {
			findings = append(findings, &IntegrationLegError{Leg: want, Reason: "holds no target; drop it from INTEGRATION_LEGS and the ci.yml matrix"})
		}
		for _, target := range fields[1:] {
			owner, known := legOf[target]
			switch {
			case !known:
				findings = append(findings, &IntegrationLegError{Leg: want, Reason: fmt.Sprintf("holds %s, which ALL_TARGETS does not list", target)})
			case owner != "":
				findings = append(findings, &IntegrationLegError{Leg: want, Reason: fmt.Sprintf("holds %s, which %s holds already", target, owner)})
			default:
				legOf[target] = want
			}
		}
	}

	for _, target := range allFields[1:] {
		if legOf[target] == "" {
			findings = append(findings, &IntegrationLegError{Reason: fmt.Sprintf("%s is in no leg; add it to one in INTEGRATION_LEGS", target)})
		}
	}

	if len(matrix) != len(legs) {
		findings = append(findings, &IntegrationLegError{Reason: fmt.Sprintf("the ci.yml matrix runs %d legs, the runner has %d", len(matrix), len(legs))})
		return findings
	}
	for i, leg := range matrix {
		if leg != i+1 {
			findings = append(findings, &IntegrationLegError{Reason: fmt.Sprintf("ci.yml matrix entry %d is %d, want %d", i+1, leg, i+1)})
		}
	}
	return findings
}

// integrationLegMatrix reads the integration job's matrix legs from ci.yml.
func integrationLegMatrix(t *testing.T, root string) []int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, ciWorkflowFile))
	require.NoError(t, err)
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Leg []int `yaml:"leg"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &wf))
	job, ok := wf.Jobs[integrationJobID]
	require.True(t, ok, "%s has no %s job", ciWorkflowFile, integrationJobID)
	return job.Strategy.Matrix.Leg
}

// runIntegrationRunner runs the suite runner with args. Only the arguments
// that exit before anything starts (`legs`, an unknown leg) are safe here.
func runIntegrationRunner(t *testing.T, args ...string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), bash, append([]string{filepath.Join(repoRoot(t), integrationRunnerPath)}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestIntegrationLegsSplitAllTargetsAndMatchTheCIMatrix(t *testing.T) {
	listing, err := runIntegrationRunner(t, "legs")
	require.NoError(t, err, listing)
	for _, finding := range integrationLegFindings(listing, integrationLegMatrix(t, repoRoot(t))) {
		t.Error(finding)
	}
}

func TestIntegrationRunnerRejectsAnUnknownLeg(t *testing.T) {
	out, err := runIntegrationRunner(t, "leg-99")
	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "leg-99 must fail before anything starts: %v\n%s", err, out)
	require.Equal(t, 2, exitErr.ExitCode())
	require.Contains(t, out, "no integration leg 99")
}

// runnerMapEntry returns the value of [key] in the runner's
// `declare -A name=( ... )` map, or "" when the map or the key is missing.
func runnerMapEntry(script, name, key string) string {
	_, body, found := strings.Cut(script, "\ndeclare -A "+name+"=(\n")
	if !found {
		return ""
	}
	body, _, _ = strings.Cut(body, "\n)")
	for _, line := range strings.Split(body, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "["+key+"]="); ok {
			return value
		}
	}
	return ""
}

// TestIntegrationRunner_ISOVMTestsRunInTheirOwnTarget pins the main-fix for
// main ac83c0e95 (run 43694406642): TestISOVMTests ran inside the iso
// package's one go test -timeout, after the multi-protocol Create subtests
// had spent it, and TestBoot refused with a negative time left. The VM tests
// run as their own iso-vm target, with their own timeout, and iso skips them.
func TestIntegrationRunner_ISOVMTestsRunInTheirOwnTarget(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), integrationRunnerPath))
	require.NoError(t, err)
	require.Equal(t, `"./test/integration/iso/..."`, runnerMapEntry(string(data), "TARGET_PACKAGES", "iso-vm"),
		"iso-vm runs the iso package")

	// The arguments run_test hands go test, read from the runner itself, so
	// dropping the -run/-skip handling or the timeout fails here.
	for _, c := range []struct {
		target string
		want   []string
	}{
		{"iso", []string{"-timeout", "35m", "-skip", "^TestISOVMTests$"}},
		{"iso-vm", []string{"-timeout", "55m", "-run", "^TestISOVMTests$"}},
	} {
		out, err := runIntegrationRunner(t, "go-test-args", c.target)
		require.NoError(t, err, out)
		require.Equal(t, c.want, strings.Fields(out), "go test arguments of %s", c.target)
	}
}

// TestIntegrationRunner_ComputeQEMUTestsRunInTheirOwnTargets pins the compute
// split (#2896): the compute package's TestQEMUOrchestrator tests drive the
// orchestrator directly, not platformd, and took 276 of compute's 467 s, so
// they run as compute-vm and compute-vm-power in other legs, and compute
// skips them. Every TestQEMUOrchestrator test is in exactly one of the two:
// compute-vm runs the prefix less the three power-cycle tests, and
// compute-vm-power runs those three.
func TestIntegrationRunner_ComputeQEMUTestsRunInTheirOwnTargets(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), integrationRunnerPath))
	require.NoError(t, err)
	for _, target := range []string{"compute", "compute-vm", "compute-vm-power"} {
		require.Equal(t, `"./test/integration/compute/..."`, runnerMapEntry(string(data), "TARGET_PACKAGES", target),
			"%s runs the compute package", target)
	}

	const power = "^TestQEMUOrchestrator(Start|Stop|SuspendResumeReboot)$"
	for _, c := range []struct {
		target string
		want   []string
	}{
		{"compute", []string{"-timeout", "30m", "-skip", "^TestQEMUOrchestrator"}},
		{"compute-vm", []string{"-timeout", "30m", "-run", "^TestQEMUOrchestrator", "-skip", power}},
		{"compute-vm-power", []string{"-timeout", "30m", "-run", power}},
	} {
		out, err := runIntegrationRunner(t, "go-test-args", c.target)
		require.NoError(t, err, out)
		require.Equal(t, c.want, strings.Fields(out), "go test arguments of %s", c.target)
	}
}

// TestIntegrationRunner_PXERunsInALegOnItsOwnDaemon pins the pxe leg
// (#1896): pxe is in ALL_TARGETS and in exactly one leg, a leg without tpm,
// and it runs after the shared-daemon suites on a platformd restarted with
// the pxe: overlay, never on the shared daemon, which carries no pxe: section.
func TestIntegrationRunner_PXERunsInALegOnItsOwnDaemon(t *testing.T) {
	listing, err := runIntegrationRunner(t, "legs")
	require.NoError(t, err, listing)
	lines := strings.Split(strings.TrimSpace(listing), "\n")
	require.NotEmpty(t, lines)
	all := strings.Fields(lines[0])
	require.NotEmpty(t, all)
	require.Equal(t, "all", all[0])
	require.Contains(t, all[1:], "pxe", "pxe is in ALL_TARGETS")

	var pxeLegs []string
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 || !slices.Contains(fields[1:], "pxe") {
			continue
		}
		pxeLegs = append(pxeLegs, fields[0])
		require.NotContains(t, fields[1:], "tpm", "%s runs pxe and tpm, which clears the daemon's swtpm", fields[0])
	}
	require.Len(t, pxeLegs, 1, "pxe is in exactly one leg")

	data, err := os.ReadFile(filepath.Join(repoRoot(t), integrationRunnerPath))
	require.NoError(t, err)
	script := string(data)
	require.Equal(t, "1", runnerMapEntry(script, "TARGET_OWN_DAEMON", "pxe"),
		"pxe is a TARGET_OWN_DAEMON suite, kept off the shared daemon")
	require.Contains(t, script, `if [ -n "${TARGET_OWN_DAEMON[$target]:-}" ]; then`,
		"the shared-daemon loop skips the TARGET_OWN_DAEMON suites")

	_, block, found := strings.Cut(script, "\n    if [ \"$RUN_PXE\" = true ]; then\n")
	require.True(t, found, "the runner has a RUN_PXE block")
	block, _, _ = strings.Cut(block, "\n    fi\n")
	for _, step := range []string{"stop_platformd", "prepare_pxe_config", `start_platformd "${PXE_PLATFORMD_CONFIG}"`, "run_test pxe", "record_result pxe"} {
		require.Contains(t, block, step, "the RUN_PXE block runs %s", step)
	}
}

// The p2p-legacy-removal suite has its own runner target; it must also be in
// ALL_TARGETS and one leg, or the integration CI legs pass without running
// it (#3232). It needs no daemon, so it is a TARGET_NO_DAEMON suite.
func TestIntegrationRunner_P2PLegacyRemovalRunsInALeg(t *testing.T) {
	const target = "p2p-legacy-removal"
	listing, err := runIntegrationRunner(t, "legs")
	require.NoError(t, err, listing)
	lines := strings.Split(strings.TrimSpace(listing), "\n")
	require.NotEmpty(t, lines)
	all := strings.Fields(lines[0])
	require.NotEmpty(t, all)
	require.Equal(t, "all", all[0])
	require.Contains(t, all[1:], target, "%s is in ALL_TARGETS", target)

	var legs []string
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) > 0 && slices.Contains(fields[1:], target) {
			legs = append(legs, fields[0])
		}
	}
	require.Len(t, legs, 1, "%s is in exactly one leg", target)

	data, err := os.ReadFile(filepath.Join(repoRoot(t), integrationRunnerPath))
	require.NoError(t, err)
	require.Equal(t, "1", runnerMapEntry(string(data), "TARGET_NO_DAEMON", target),
		"%s runs in-process, without the shared platformd", target)
}

func TestIntegrationLegFindingsAcceptAPartition(t *testing.T) {
	listing := "all a b c compute\nleg-1 a c\nleg-2 b compute\n"
	require.Empty(t, integrationLegFindings(listing, []int{1, 2}))
}

func TestIntegrationLegFindingsRejectEachInconsistency(t *testing.T) {
	tests := []struct {
		name    string
		listing string
		matrix  []int
		want    string
	}{
		{"target in no leg", "all a b\nleg-1 a\n", []int{1}, "b is in no leg"},
		{"target in two legs", "all a b\nleg-1 a b\nleg-2 b\n", []int{1, 2}, "holds b, which leg-1 holds already"},
		{"target outside all", "all a\nleg-1 a z\n", []int{1}, "holds z, which ALL_TARGETS does not list"},
		{"empty leg", "all a\nleg-1 a\nleg-2\n", []int{1, 2}, "holds no target"},
		{"misnumbered leg", "all a b\nleg-1 a\nleg-3 b\n", []int{1, 2}, "is not leg-2"},
		{"matrix short", "all a b\nleg-1 a\nleg-2 b\n", []int{1}, "runs 1 legs, the runner has 2"},
		{"matrix misnumbered", "all a b\nleg-1 a\nleg-2 b\n", []int{2, 1}, "matrix entry 1 is 2"},
		{"no all line", "leg-1 a\n", []int{1}, "does not start with the `all` line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := integrationLegFindings(tt.listing, tt.matrix)
			require.NotEmpty(t, findings)
			var reasons []string
			for _, f := range findings {
				reasons = append(reasons, f.Error())
			}
			require.Contains(t, strings.Join(reasons, "\n"), tt.want)
		})
	}
}

// runOutsideLegs runs `outside-legs` on a copy of the runner whose text edit
// turns into, beside the two scripts it sources, so a test can drive the
// listing's refusals without touching the real runner.
func runOutsideLegs(t *testing.T, edit func(string) string) (string, int) {
	t.Helper()
	src := filepath.Join(repoRoot(t), filepath.Dir(integrationRunnerPath))
	dir := t.TempDir()
	for _, name := range []string{"swtpm-provision.sh", "wait-for.sh"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	data, err := os.ReadFile(filepath.Join(src, integrationRunner))
	require.NoError(t, err)
	edited := edit(string(data))
	require.NotEqual(t, string(data), edited, "the edit must change the runner")
	runner := filepath.Join(dir, integrationRunner)
	require.NoError(t, os.WriteFile(runner, []byte(edited), 0o600))
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	out, err := exec.CommandContext(t.Context(), bash, runner, "outside-legs").CombinedOutput()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	require.NoError(t, err, string(out))
	return string(out), 0
}

// TestIntegrationRunnerListsTheTargetsOutsideEveryLeg pins #3098: the targets
// no CI leg runs are listed, each with its reason, and none of them is in a
// leg.
func TestIntegrationRunnerListsTheTargetsOutsideEveryLeg(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), integrationRunnerPath))
	require.NoError(t, err)
	require.NotEmpty(t, runnerMapEntry(string(data), "OUTSIDE_LEGS", "bmc"), "the runner records why bmc is in no leg")

	listing, err := runIntegrationRunner(t, "legs")
	require.NoError(t, err, listing)
	inLeg := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n")[1:] {
		for _, target := range strings.Fields(line)[1:] {
			inLeg[target] = true
		}
	}

	out, err := runIntegrationRunner(t, "outside-legs")
	require.NoError(t, err, out)
	require.Empty(t, outsideLegsProblems(out, inLeg), out)
}

// outsideLegsTargets are the TARGET_PACKAGES keys no CI leg runs (#3098).
var outsideLegsTargets = []string{
	"barrier-gate", "bmc", "cold-start", "diskimage", "diskimage-userspace",
	"ipsec", "nat64", "netboot", "sdn-topology", "secureboot", "testenv-enrollment",
}

// outsideLegsProblems returns what is wrong with an outside-legs listing: it
// must hold exactly one line per outsideLegsTargets key, each with a nonblank
// reason, and no line naming a target a leg runs or no expected key.
func outsideLegsProblems(out string, inLeg map[string]bool) []string {
	want := map[string]bool{}
	for _, target := range outsideLegsTargets {
		want[target] = true
	}
	var problems []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		target, reason, _ := strings.Cut(line, " ")
		switch {
		case strings.TrimSpace(reason) == "":
			problems = append(problems, target+" carries no reason")
		case inLeg[target]:
			problems = append(problems, target+" is listed outside every leg but a leg runs it")
		case !want[target]:
			problems = append(problems, target+" is no expected outside-legs target")
		}
		if seen[target] {
			problems = append(problems, target+" is listed twice")
		}
		seen[target] = true
	}
	for _, target := range outsideLegsTargets {
		if !seen[target] {
			problems = append(problems, target+" is missing")
		}
	}
	return problems
}

// TestOutsideLegsProblemsRejectAnIncompleteOrMalformedListing proves the
// success test fails on a listing that omits a target, repeats one, adds an
// unexpected one, or gives one no reason.
func TestOutsideLegsProblemsRejectAnIncompleteOrMalformedListing(t *testing.T) {
	var full []string
	for _, target := range outsideLegsTargets {
		full = append(full, target+" a reason")
	}
	without := func(drop string) []string {
		var kept []string
		for _, line := range full {
			if line != drop {
				kept = append(kept, line)
			}
		}
		return kept
	}
	require.Empty(t, outsideLegsProblems(strings.Join(full, "\n"), nil), "the complete listing passes")
	for _, c := range []struct {
		name  string
		lines []string
		inLeg map[string]bool
		want  string
	}{
		{"omits diskimage", without("diskimage a reason"), nil, "diskimage is missing"},
		{"omits diskimage-userspace", without("diskimage-userspace a reason"), nil, "diskimage-userspace is missing"},
		{"omits sdn-topology", without("sdn-topology a reason"), nil, "sdn-topology is missing"},
		{"repeats bmc", append(without(""), "bmc again"), nil, "bmc is listed twice"},
		{"blank reason", append(without("bmc a reason"), "bmc   "), nil, "bmc carries no reason"},
		{"unexpected target", append(without(""), "acme a reason"), nil, "acme is no expected outside-legs target"},
		{"target a leg runs", without(""), map[string]bool{"bmc": true}, "bmc is listed outside every leg but a leg runs it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.Contains(t, outsideLegsProblems(strings.Join(c.lines, "\n"), c.inLeg), c.want)
		})
	}
}

func TestIntegrationRunnerOutsideLegsRefusesAnUnrecordedOrStaleTarget(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(string) string
		want string
	}{
		{"target in no leg and not recorded", func(s string) string {
			return strings.Replace(s, "    [bmc]=\"needs platformd started against the vBMC config\"\n", "", 1)
		}, "bmc is in no leg and not in OUTSIDE_LEGS"},
		{"recorded target a leg runs", func(s string) string {
			return strings.Replace(s, "declare -A OUTSIDE_LEGS=(\n", "declare -A OUTSIDE_LEGS=(\n    [acme]=\"x\"\n", 1)
		}, "OUTSIDE_LEGS names acme, which a leg runs"},
		{"recorded key that is no target", func(s string) string {
			return strings.Replace(s, "declare -A OUTSIDE_LEGS=(\n", "declare -A OUTSIDE_LEGS=(\n    [nosuch]=\"x\"\n", 1)
		}, "OUTSIDE_LEGS names nosuch, which is no TARGET_PACKAGES key"},
		{"slice whose full run needs caller inputs, unrecorded", func(s string) string {
			_, entry, _ := strings.Cut(s, "\n    [testenv-enrollment]=\"its full run")
			entry, _, _ = strings.Cut(entry, "\n")
			return strings.Replace(s, "\n    [testenv-enrollment]=\"its full run"+entry, "", 1)
		}, "testenv-enrollment is in no leg and not in OUTSIDE_LEGS"},
		{"slice whose parent runs without its environment", func(s string) string {
			return strings.Replace(s, "    [ipxe]='IPXE_DHCP_ENABLED=1'\n", "", 1)
		}, "ipxe-dhcp is in no leg and not in OUTSIDE_LEGS"},
		{"slice whose parent is in no leg", func(s string) string {
			return strings.Replace(s, "    [lb]=sdn\n", "    [lb]=bmc\n", 1)
		}, "lb is in no leg and not in OUTSIDE_LEGS"},
		{"slice outside its parent's packages", func(s string) string {
			return strings.Replace(s, "    [ipxe-dhcp]=ipxe\n", "    [ipxe-dhcp]=root\n", 1)
		}, "ipxe-dhcp is in no leg and not in OUTSIDE_LEGS"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, rc := runOutsideLegs(t, c.edit)
			require.Equal(t, 1, rc, out)
			require.Contains(t, out, c.want)
		})
	}
}
