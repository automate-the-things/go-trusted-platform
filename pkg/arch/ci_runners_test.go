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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// hostedRunner is where every ci.yml job runs unless it is waived off
	// (ruling 1006): the standard GitHub-hosted runner.
	hostedRunner = "ubuntu-latest"
	// selfHostedWaiver opens the waiver a job that leaves hostedRunner
	// carries in its runs-on line comment, followed by a category and a
	// measured reason.
	selfHostedWaiver = "# self-hosted: "
)

// waiverCategories are the categories a ci.yml waiver may name: the job
// needs specific hardware, or it needs more than a standard hosted runner's
// 4 vCPU, 16 GB memory, about 14 GB free disk or 6 hours. `credential:` is
// only for the Codex review job in code-review.yml, never in ci.yml.
var waiverCategories = []string{"hardware", "oversize"}

// runnerJob is one ci.yml job's runs-on node.
type runnerJob struct {
	name   string
	runsOn *yaml.Node
	cond   string // the job-level if:, "" when there is none
	uses   string // the reusable workflow a caller job runs, "" when none
	steps  bool   // the job has a steps key
}

// isFailureIssueRunner reports whether j is ci-template v1.81's
// failure-issue caller: exactly that job, calling exactly
// failureIssueWorkflow, with no runs-on and no steps of its own. GitHub
// allows a `uses:` caller no runs-on; failure-issue.yml's own job runs on
// hostedRunner. Any other job without runs-on is still refused, and the
// caller is held to its own rules by failureIssueFindings.
func isFailureIssueRunner(j runnerJob) bool {
	return isFailureIssueCaller(j.name, j.uses) && j.runsOn == nil && !j.steps
}

// runnerJobs parses ci.yml and returns its jobs in order, or a problem.
func runnerJobs(body []byte) ([]runnerJob, string) {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return nil, "ci.yml does not parse: " + errString(err)
	}
	jobs := mapValue(doc.Content[0], "jobs")
	if jobs == nil || len(jobs.Content) == 0 {
		return nil, "ci.yml has no jobs"
	}
	var out []runnerJob
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		j := runnerJob{name: jobs.Content[i].Value, runsOn: mapValue(jobs.Content[i+1], "runs-on")}
		if c := mapValue(jobs.Content[i+1], "if"); c != nil {
			j.cond = c.Value
		}
		if u := mapValue(jobs.Content[i+1], "uses"); u != nil {
			j.uses = u.Value
		}
		j.steps = mapValue(jobs.Content[i+1], "steps") != nil
		out = append(out, j)
	}
	return out, ""
}

// waiverProblem checks the self-hosted waiver in a runs-on line comment and
// returns "" when it names an allowed category and a non-empty reason.
func waiverProblem(comment string) string {
	i := strings.Index(comment+" ", strings.TrimSpace(selfHostedWaiver)+" ")
	if i < 0 {
		return "carries no `" + selfHostedWaiver + "hardware: <reason>` or `" + selfHostedWaiver + "oversize: <reason>` waiver"
	}
	rest := strings.TrimSpace(comment[i+len(strings.TrimSpace(selfHostedWaiver)):])
	category, reason, ok := strings.Cut(rest, ":")
	category = strings.TrimSpace(category)
	switch {
	case ok && category == "credential":
		return "has a credential: waiver, which only the Codex review job in code-review.yml may carry"
	case !ok || !slices.Contains(waiverCategories, category):
		return "has a waiver that names no category: want `" + selfHostedWaiver + "hardware: <reason>` or `" + selfHostedWaiver + "oversize: <reason>`, got " + strconv.Quote(comment)
	case strings.TrimSpace(reason) == "":
		return "has a " + category + ": waiver with an empty reason"
	}
	return ""
}

// runnerProblems lists every ci.yml job whose runs-on breaks the runner
// rule, given the workflow's text: a job runs on hostedRunner, or on a
// self-hosted label with a categorised waiver, and never on an expression,
// which can pick a self-hosted label.
func runnerProblems(body []byte) []string {
	jobs, problem := runnerJobs(body)
	if problem != "" {
		return []string{problem}
	}
	var problems []string
	for _, j := range jobs {
		where := "job " + j.name
		switch {
		case isFailureIssueRunner(j):
			// ci-template v1.81: the failure-issue caller runs no runner of
			// its own; failure-issue.yml's job is hosted.
		case j.name == forgejoPublishJob:
			// ci-template v1.85: Forgejo only, never on a GitHub runner.
		case j.runsOn == nil:
			problems = append(problems, where+" has no runs-on")
		case j.runsOn.Kind != yaml.ScalarNode:
			problems = append(problems, where+" runs on a label list; every job runs on "+hostedRunner+" or one self-hosted label with a waiver")
			if p := waiverProblem(j.runsOn.LineComment); p != "" {
				problems = append(problems, where+" "+p)
			}
		case isSelectionRunsOn(j.runsOn.Value):
			// The preflight selection; its step keeps fork pull requests hosted.
		case isHostedGitleaks(j):
			// ci-template v1.80: hosted on github.com. The other label is the
			// off-github.com fallback, and the job runs on a pull request or
			// merge group diff only.
		case isLightPreflight(j):
			// ci-template v1.95.0: the first attempt of a same-repository pull
			// request's run only, so no fork reaches the self-hosted unit.
		case isQueueGate(j):
			// ci-template v1.97.0: the first attempt of a merge_group run only,
			// which no fork starts; every other run reads the selection.
		case isPoolPreflight(j):
			// ci-template v1.65: hosted unless CI_RUNNER_POOL is balanced, and
			// then only a push to main or a same-repository pull request
			// leaves the hosted runner, so no fork reaches it.
		case strings.Contains(j.runsOn.Value, "${{"):
			problems = append(problems, where+" runs on an expression, which can pick a self-hosted label: "+strconv.Quote(j.runsOn.Value))
		case j.runsOn.Value != hostedRunner:
			if p := waiverProblem(j.runsOn.LineComment); p != "" {
				problems = append(problems, where+" runs on "+strconv.Quote(j.runsOn.Value)+" and "+p)
			}
		}
		// A self-hosted runner is persistent: fork pull requests must
		// never reach it, so the job's if: carries the same-repository guard.
		if j.runsOn != nil && (j.runsOn.Kind != yaml.ScalarNode || (j.runsOn.Value != hostedRunner && !isSelectionRunsOn(j.runsOn.Value) && !isPoolPreflight(j) && !isLightPreflight(j) && !isQueueGate(j) && !isHostedGitleaks(j))) &&
			!strings.Contains(j.cond, sameRepoExpr) &&
			// ci-template v1.85: the Forgejo publish job runs on a main push
			// only, which no fork pull request reaches.
			(j.name != forgejoPublishJob || !strings.Contains(j.cond, forgejoPublishMainPush)) {
			problems = append(problems, where+": self-hosted runner without the fork guard")
		}
	}
	return problems
}

const (
	// lightPreflightRunsOn is preflight's runner since ci-template v1.95.0:
	// under CI_RUNNER_POOL=balanced, a self-hosted unit with the pool label in
	// CI_LIGHT_RUNNER and pr-tier, for the first attempt of a same-repository
	// pull request's run; ubuntu-latest for everything else. No other job may
	// carry it.
	lightPreflightRunsOn = `${{ github.server_url == 'https://github.com' && vars.CI_RUNNER_POOL == 'balanced' && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.run_attempt == 1 && contains(fromJSON('["light","bigdisk","bigdisk-docker"]'), vars.CI_LIGHT_RUNNER) && fromJSON(format('["self-hosted","linux","x64","{0}","pr-tier"]', vars.CI_LIGHT_RUNNER)) || 'ubuntu-latest' }}`

	// gateQueueRunsOn is CI Gate's runner since ci-template v1.97.0: for the
	// first attempt of a merge_group run, a self-hosted unit with the pool label
	// in CI_LIGHT_RUNNER and pr-tier, under every CI_RUNNER_POOL; else
	// selectionGate. No fork reaches a merge_group run. No other job may carry
	// it.
	gateQueueRunsOn = `${{ github.server_url == 'https://github.com' && github.event_name == 'merge_group' && github.run_attempt == 1 && contains(fromJSON('["light","bigdisk","bigdisk-docker"]'), vars.CI_LIGHT_RUNNER) && fromJSON(format('["self-hosted","linux","x64","{0}","pr-tier"]', vars.CI_LIGHT_RUNNER)) || github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner || '"ubuntu-latest"') || 'ubuntu-latest' }}`

	// withdrawnQueuePreflightRunsOn is preflight's runner of ci-template
	// v1.89.0: a merge queue unit in a merge_group run when
	// CI_QUEUE_RUNNER_LABEL is `merge-queue`, hosted otherwise. v1.89.1
	// withdrew it; the mutation tests prove it is refused if it comes back.
	withdrawnQueuePreflightRunsOn = `${{ github.event_name == 'merge_group' && vars.CI_QUEUE_RUNNER_LABEL == 'merge-queue' && fromJSON('["self-hosted","linux","x64","bigdisk","merge-queue"]') || 'ubuntu-latest' }}`

	// withdrawnQueueGitleaksRunsOn is gitleaks' runner of ci-template v1.89.0:
	// a merge queue unit as withdrawnQueuePreflightRunsOn, otherwise
	// gitleaksRunsOn. v1.89.1 withdrew it; the mutation tests prove it is
	// refused if it comes back.
	withdrawnQueueGitleaksRunsOn = `${{ github.event_name == 'merge_group' && vars.CI_QUEUE_RUNNER_LABEL == 'merge-queue' && fromJSON('["self-hosted","linux","x64","bigdisk","merge-queue"]') || github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}`

	// gitleaksRunsOn is gitleaks' runner since ci-template v1.80: hosted on
	// github.com; 'batch' is the off-github.com fallback. No other job may
	// carry it.
	gitleaksRunsOn = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}"

	// gitleaksIfPrefix opens gitleaks' if:: a pull request or merge group
	// diff, never a draft, so no push, schedule or dispatch runs it.
	gitleaksIfPrefix = "${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && !github.event.pull_request.draft && "
)

// isHostedGitleaks is the named allow for the v1.80 gitleaks job: exactly
// that job, on exactly gitleaksRunsOn, under exactly its diff-only if:. Any
// other job on that expression, or gitleaks on another event, is refused.
func isHostedGitleaks(j runnerJob) bool {
	return j.name == "gitleaks" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode &&
		j.runsOn.Value == gitleaksRunsOn && strings.HasPrefix(j.cond, gitleaksIfPrefix)
}

// gosecNightlyProblems checks that v1.80 moved gosec out of ci.yml: ci.yml
// has no gosec job, and nightly.yml's scans job calls scans.yml, whose
// `make security-novuln` step runs gosec.
func gosecNightlyProblems(ci, nightly, scans []byte) []string {
	var problems []string
	jobsOf := func(file string, body []byte) *yaml.Node {
		var doc yaml.Node
		if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
			problems = append(problems, file+" does not parse: "+errString(err))
			return nil
		}
		return mapValue(doc.Content[0], "jobs")
	}
	if mapValue(jobsOf("ci.yml", ci), "gosec") != nil {
		problems = append(problems, "ci.yml has a gosec job; v1.80 runs gosec nightly in scans.yml")
	}
	call := mapValue(mapValue(jobsOf("nightly.yml", nightly), "scans"), "uses")
	if call == nil || call.Value != "./.github/workflows/scans.yml" {
		problems = append(problems, "nightly.yml has no scans job calling ./.github/workflows/scans.yml")
	}
	found := false
	if steps := mapValue(mapValue(jobsOf("scans.yml", scans), "scans"), "steps"); steps != nil {
		for _, st := range steps.Content {
			if r := mapValue(st, "run"); r != nil && strings.Contains(r.Value, "make security-novuln") {
				found = true
			}
		}
	}
	if !found {
		problems = append(problems, "scans.yml's scans job has no `make security-novuln` step (gosec)")
	}
	return problems
}

// isLightPreflight is the named allow for the v1.95.0 preflight: exactly that
// job, on exactly lightPreflightRunsOn.
func isLightPreflight(j runnerJob) bool {
	return j.name == "preflight" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode && j.runsOn.Value == lightPreflightRunsOn
}

// isQueueGate is the named allow for the v1.97.0 CI Gate: exactly that job, on
// exactly gateQueueRunsOn.
func isQueueGate(j runnerJob) bool {
	return j.name == "ci-gate" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode && j.runsOn.Value == gateQueueRunsOn
}

// isPoolPreflight reports whether j is the preflight job on exactly the
// ci-template v1.65 expression; on any other job, or any other expression,
// the runner rule refuses it.
func isPoolPreflight(j runnerJob) bool {
	return j.name == "preflight" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode && j.runsOn.Value == poolPreflightRunsOn
}

// mapValue returns the value of key in the mapping n, or nil.
func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return "empty document"
	}
	return err.Error()
}

func readCI(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	return b
}

// TestCIGateHasNoToken requires `permissions: {}` on the ci-gate job. The job
// reads the results of the jobs it needs and nothing else, so its token
// carries no right, whatever the workflow grants.
func TestCIGateHasNoToken(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal(readCI(t), &doc); err != nil || len(doc.Content) == 0 {
		t.Fatalf("parse ci.yml: %s", errString(err))
	}
	gate := mapValue(mapValue(doc.Content[0], "jobs"), "ci-gate")
	if gate == nil {
		t.Fatal("ci.yml has no ci-gate job")
	}
	perms := mapValue(gate, "permissions")
	if perms == nil {
		t.Fatal("ci-gate has no permissions key, so it takes the workflow's; want permissions: {}")
	}
	if perms.Kind != yaml.MappingNode || len(perms.Content) != 0 {
		t.Errorf("ci-gate permissions = %q with %d nodes, want {}", perms.Value, len(perms.Content))
	}
}

// TestCIRunsHostedFirst holds the runner rule on ci.yml: every job runs on
// hostedRunner, or on one self-hosted label whose runs-on line carries a
// categorised waiver.
func TestCIRunsHostedFirst(t *testing.T) {
	for _, p := range runnerProblems(readCI(t)) {
		t.Error(p)
	}
}

// The runner selection (ci-template v1.60): the preflight step `Balanced
// runner pool (ruling 1137)` decides once per run whether its jobs run on the
// GitHub-hosted default or the self-hosted pool, and every job that reads
// the selection takes that decision. Off github.com each job keeps its label.
const (
	selectionStep      = "Balanced runner pool (ruling 1137)"
	selectionRunner    = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner) || 'ubuntu-latest' }}"
	selectionDocker    = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_docker) || 'ubuntu-latest' }}"
	selectionGate      = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner || '\"ubuntu-latest\"') || 'ubuntu-latest' }}"
	selectionForkGuard = `if [ "$HEAD_REPO" != "$REPO" ]; then`
	// DS-10475: the event case is an allow-list; a push counts only on
	// refs/heads/main and every other event takes the hosted default.
	selectionEventCase   = "case \"$EVENT\" in\n"
	selectionMainGuard   = `if [ "$REF" != refs/heads/main ]; then`
	selectionOtherEvents = "  *)\n    hosted_only "
	// v1.66: a merge_group run reaches the balance only on its queue ref.
	selectionQueueGuard = "refs/heads/gh-readonly-queue/*) ;;\n"
	selectionTie        = `[ "$SQ" -le "$HQ" ] && pick=self`
	// selectionPoolGate is the hosted value of ci-template v1.86.1's
	// CI_RUNNER_POOL (v1.64: every value but `balanced`): under `hosted` the
	// step emits the hosted label for both outputs and exits, before the
	// event case, the v1.63 main-only labels or any API call.
	selectionPoolGate = `if [ "$POOL" = hosted ]; then`
	// selectionPoolValues is v1.86.1's value check: CI_RUNNER_POOL is
	// hosted, self-hosted or balanced; any other value fails the step with
	// an ::error:: (exit 1) before the hosted default.
	selectionPoolValues = "case \"${POOL:-}\" in\n  hosted | self-hosted | balanced) ;;\n  *)\n"
	// ci-template v1.67: preflight's first step holds a pull request run
	// (a draft, a conflict with the base, a hold label); the guard follows
	// it and sets `held`, and the selection, after both, skips on `held`.
	holdStep         = "Hold a pull request run (v1.67)"
	holdStepIf       = "${{ github.event_name == 'pull_request' }}"
	guardStep        = "Is a main push run of this workflow in flight?"
	selectionHeldIf  = "${{ steps.guard.outputs.verdict != 'held' }}"
	selectionQueueQL = "${{ vars.CI_QUEUE_RUNNER_LABEL }}"
	selectionPoolEnv = "${{ vars.CI_RUNNER_POOL }}"
	// withdrawnPreflightRunsOn is preflight's runs-on before ci-template
	// v1.64 (v1.60, #2387): the bigdisk pool, or CI_PREFLIGHT_RUNS_ON, on a
	// push to main or a same-repository pull request, whatever the pool.
	// v1.65 reads it only under CI_RUNNER_POOL=balanced (poolPreflightRunsOn);
	// the bare expression is kept here only so the mutation tests prove it
	// is refused if it comes back.
	// poolPreflightRunsOn is preflight's runs-on since ci-template v1.66
	// (handbook #172): when CI_RUNNER_POOL is `balanced`, ubuntu-latest on a
	// push to main with both main-only labels non-empty (v1.65 spliced the
	// raw label in; v1.66 never reads the value), otherwise bigdisk or
	// CI_PREFLIGHT_RUNS_ON for a push to main, a same-repository pull request
	// and a merge_group run, ubuntu-latest for every other event and a fork
	// pull request; without `balanced`, ubuntu-latest on every event, as in
	// v1.64. Only preflight may carry it.
	poolPreflightRunsOn      = `${{ vars.CI_RUNNER_POOL == 'balanced' && (github.server_url == 'https://github.com' && github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.CI_MAIN_RUNNER_LABEL && vars.CI_MAIN_RUNNER_LABEL_DOCKER && 'ubuntu-latest' || github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) || github.event_name == 'merge_group') && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest') || 'ubuntu-latest' }}`
	withdrawnPreflightRunsOn = `${{ github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest' }}`
)

// selectionEventArms are the arms of the selection step's event case, in
// order: nothing but a push, a pull request and (ci-template v1.66) a
// merge_group run on its queue ref may reach the API count.
var selectionEventArms = []string{"push", "pull_request", "merge_group", "*"}

// eventArms returns the patterns of the arms of the `case "$EVENT" in` block
// of run, an arm being a line at the case's indent plus two that ends its
// pattern with `)`; nil when run has no such block.
func eventArms(run string) []string {
	start := strings.Index(run, selectionEventCase)
	if start < 0 {
		return nil
	}
	lineStart := strings.LastIndex(run[:start], "\n") + 1
	indent := run[lineStart:start]
	if strings.TrimSpace(indent) != "" {
		return nil
	}
	armIndent := indent + "  "
	var arms []string
	for _, l := range strings.Split(run[start+len(selectionEventCase):], "\n") {
		if strings.TrimSpace(l) == "esac" && strings.HasPrefix(l, indent+"esac") {
			return arms
		}
		if !strings.HasPrefix(l, armIndent) || strings.HasPrefix(l, armIndent+" ") {
			continue
		}
		if pattern, _, ok := strings.Cut(strings.TrimPrefix(l, armIndent), ")"); ok {
			arms = append(arms, pattern)
		}
	}
	return nil
}

// selectionRunsOn is the runs-on every job of ci.yml carries under v1.48:
// a job whose steps run Docker reads runner_docker, CI Gate reads runner with
// the hosted fallback, the others read runner. preflight takes
// hostedRunner (ci-template v1.76, and again v1.89.1; v1.89.0 had
// withdrawnQueuePreflightRunsOn, v1.65 poolPreflightRunsOn, v1.60
// withdrawnPreflightRunsOn); image and build-go read
// runner_docker since CI audit item 2 split the oversize serial image job.
var selectionRunsOn = map[string]string{
	"preflight": lightPreflightRunsOn, // v1.95.0: hosted but for a pull request's first attempt
	"lint":      selectionDocker,
	"unit":      selectionDocker,
	"vet":       selectionDocker,
	// v1.80: gosec left ci.yml for nightly.yml's scans (gosecRunsNightly).
	"image":             selectionDocker,
	"build-go":          selectionDocker,
	"lint-gates":        selectionRunner,
	"sdkjs":             selectionRunner,
	"race":              selectionRunner,
	"coverage":          selectionRunner,
	"integration-image": selectionDocker,
	"integration":       selectionDocker,
	"soak":              selectionDocker,
	"fips":              selectionRunner,
	// #3451: each leg builds in the toolchain image, the comparison does not.
	"reproducible-build":   selectionDocker,
	"reproducible-compare": selectionRunner,
	"signatures":           selectionRunner,
	"template-harness":     hostedRunner,    // v1.78: hosted on every event
	"gitleaks":             gitleaksRunsOn,  // v1.80, v1.89.1: hosted on github.com
	"ci-gate":              gateQueueRunsOn, // v1.97.0: selectionGate but for a merge group's first attempt
	// ci-template v1.85 (#3026): the toolchain image is built once, and the
	// integration image published, on a hosted runner on github.com.
	"toolchain":                 hostedRunner,
	"publish-integration-image": hostedRunner,
	// #3133: the image reaches the legs' daemons on the legs' runner label.
	"integration-distribute": selectionDocker,
}

// forgejoPublishJob is ci-template v1.85's Forgejo publish job (#3026). Its
// `if:` holds it off github.com, so it runs on the Forgejo release runner's
// label list and never on a GitHub runner: the hosted-first rule and the
// v1.48 selection do not apply to it.
const forgejoPublishJob = "publish-images"

// forgejoPublishMainPush is the part of forgejoPublishJob's `if:` that holds
// it to a main push, its fork guard.
const forgejoPublishMainPush = "github.event_name == 'push' && github.ref == 'refs/heads/main'"

// isSelectionRunsOn reports whether runsOn is one of the v1.48 forms.
func isSelectionRunsOn(runsOn string) bool {
	return runsOn == selectionRunner || runsOn == selectionDocker || runsOn == selectionGate
}

// selectionProblems lists every way ci.yml departs from the v1.48 runner
// selection.
func selectionProblems(body []byte) []string {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return []string{"ci.yml does not parse: " + errString(err)}
	}
	root := doc.Content[0]
	var problems []string
	env := mapValue(root, "env")
	for _, key := range []string{"HOSTED_JOBS_PER_REPO", "HOSTED_QUEUE_GRACE_SECONDS"} {
		if mapValue(env, key) != nil {
			problems = append(problems, "env "+key+" is a v1.48 limit; the limits are repository variables")
		}
	}
	jobs := mapValue(root, "jobs")
	if jobs == nil {
		return append(problems, "ci.yml has no jobs")
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		name, job := jobs.Content[i].Value, jobs.Content[i+1]
		seen[name] = true
		// ci-template v1.81: the failure-issue caller reads no selection; it
		// has no runs-on, and failure-issue.yml's job is hosted.
		if uses := mapValue(job, "uses"); uses != nil && isFailureIssueRunner(runnerJob{name: name, uses: uses.Value, runsOn: mapValue(job, "runs-on"), steps: mapValue(job, "steps") != nil}) {
			continue
		}
		if name == forgejoPublishJob {
			continue
		}
		want, known := selectionRunsOn[name]
		if !known {
			problems = append(problems, "job "+name+" has no v1.48 runner in this test")
			continue
		}
		runsOn := mapValue(job, "runs-on")
		if runsOn == nil || runsOn.Kind != yaml.ScalarNode || runsOn.Value != want {
			got := "<none>"
			if runsOn != nil {
				got = runsOn.Value
			}
			problems = append(problems, "job "+name+" runs on "+strconv.Quote(got)+", want "+strconv.Quote(want))
		}
		if !isSelectionRunsOn(want) && want != gateQueueRunsOn {
			continue
		}
		needsPreflight := false
		if needs := mapValue(job, "needs"); needs != nil {
			needsPreflight = needs.Value == "preflight"
			for _, n := range needs.Content {
				needsPreflight = needsPreflight || n.Value == "preflight"
			}
		}
		if !needsPreflight {
			problems = append(problems, "job "+name+" reads needs.preflight.outputs but does not need preflight")
		}
	}
	for name := range selectionRunsOn {
		if !seen[name] {
			problems = append(problems, "job "+name+" is missing")
		}
	}
	preflight := mapValue(jobs, "preflight")
	outputs := mapValue(preflight, "outputs")
	for key, want := range map[string]string{
		"runner":        "${{ steps.runner.outputs.runner }}",
		"runner_docker": "${{ steps.runner.outputs.runner_docker }}",
	} {
		if v := mapValue(outputs, key); v == nil || v.Value != want {
			problems = append(problems, "preflight output "+key+" is not "+want)
		}
	}
	if p := mapValue(mapValue(preflight, "permissions"), "actions"); p == nil || p.Value != "read" {
		problems = append(problems, "preflight lacks actions: read")
	}
	if p := mapValue(mapValue(preflight, "permissions"), "pull-requests"); p == nil || p.Value != "read" {
		problems = append(problems, "preflight lacks pull-requests: read, which the v1.67 hold step reads the live PR with")
	}
	steps := mapValue(preflight, "steps")
	if steps == nil || len(steps.Content) == 0 {
		return append(problems, "preflight has no steps")
	}
	// v1.67: hold, guard, selection, then the first checkout.
	stepAt := func(name string) int {
		for i, st := range steps.Content {
			if n := mapValue(st, "name"); n != nil && n.Value == name {
				return i
			}
		}
		return -1
	}
	checkout := len(steps.Content)
	for i, st := range steps.Content {
		if u := mapValue(st, "uses"); u != nil && strings.HasPrefix(u.Value, "actions/checkout@") {
			checkout = i
			break
		}
	}
	hold, guard, sel := stepAt(holdStep), stepAt(guardStep), stepAt(selectionStep)
	if hold != 0 {
		problems = append(problems, "preflight's first step is not "+strconv.Quote(holdStep)+" (ci-template v1.67)")
	} else if v := mapValue(steps.Content[0], "if"); v == nil || v.Value != holdStepIf {
		problems = append(problems, "the hold step's if: is not "+holdStepIf)
	}
	if sel < 0 {
		return append(problems, "preflight has no step "+strconv.Quote(selectionStep))
	}
	if guard < 0 || guard > sel || sel > checkout {
		problems = append(problems, "the selection step does not follow the guard and come before any checkout (ci-template v1.67)")
	}
	selNode := steps.Content[sel]
	if v := mapValue(selNode, "if"); v == nil || v.Value != selectionHeldIf {
		problems = append(problems, "the selection step's if: is not "+selectionHeldIf+": a held run makes no selection (ci-template v1.67)")
	}
	if mapValue(mapValue(selNode, "env"), "QL") != nil {
		problems = append(problems, "the selection step reads env QL; a merge_group run is hosted and takes no queue runner label (ci-template v1.94.0)")
	}
	if id := mapValue(selNode, "id"); id == nil || id.Value != "runner" {
		problems = append(problems, "the selection step's id is not runner")
	}
	run := ""
	if r := mapValue(selNode, "run"); r != nil {
		run = r.Value
	}
	// ci-template v1.68: the queue label's own `case "$EVENT" in` (a
	// merge_group arm) comes before the v1.64 hosted default, so the event
	// allow-list is the event case after that default (allowList).
	pool := strings.Index(run, selectionPoolGate)
	allowList := ""
	if pool >= 0 {
		allowList = run[pool:]
	}
	for _, want := range []string{selectionEventCase, selectionMainGuard, selectionForkGuard, selectionOtherEvents, selectionQueueGuard, selectionTie, `emit "$(selfhosted bigdisk)" "$(selfhosted bigdisk-docker)"`} {
		if !strings.Contains(allowList, want) {
			problems = append(problems, "the selection step's run lacks "+strconv.Quote(want))
		}
	}
	if v := mapValue(mapValue(selNode, "env"), "POOL"); v == nil || v.Value != selectionPoolEnv {
		problems = append(problems, "the selection step's env POOL is not "+selectionPoolEnv+" (ci-template v1.64)")
	}
	if pool < 0 || !strings.Contains(allowList, selectionEventCase) {
		problems = append(problems, "the selection step's run lacks "+strconv.Quote(selectionPoolGate)+" before its event case: unless CI_RUNNER_POOL is balanced every job is hosted (ci-template v1.64)")
	} else if gate, _, _ := strings.Cut(run[pool:], "\nfi\n"); !strings.Contains(gate, `emit "$HOSTED" "$HOSTED"`) || !strings.Contains(gate, "exit 0") {
		problems = append(problems, "the selection step's v1.64 hosted default does not emit the hosted label and exit")
	}
	// v1.86.1: the value check comes before the hosted default and fails.
	if vc := strings.Index(run, selectionPoolValues); vc < 0 || (pool >= 0 && vc > pool) {
		problems = append(problems, "the selection step's run lacks "+strconv.Quote(selectionPoolValues)+" before the hosted default: CI_RUNNER_POOL is hosted, self-hosted or balanced (ci-template v1.86.1)")
	} else if arm, _, _ := strings.Cut(run[vc+len(selectionPoolValues):], ";;"); !strings.Contains(arm, "::error::") || !strings.Contains(arm, "exit 1") {
		problems = append(problems, "the selection step's CI_RUNNER_POOL check does not fail with an ::error:: on another value (ci-template v1.86.1)")
	}
	if arms := eventArms(allowList); !slices.Equal(arms, selectionEventArms) {
		problems = append(problems, fmt.Sprintf("the selection step's event case has the arms %q, want %q: only a push to refs/heads/main, a pull request from this repository or a merge queue run may reach a self-hosted runner (DS-10475, v1.66)", arms, selectionEventArms))
	}
	return problems
}

func TestCIJobsReadThePreflightRunnerSelection(t *testing.T) {
	for _, p := range selectionProblems(readCI(t)) {
		t.Error(p)
	}
}

// TestGosecRunsNightly pins ci-template v1.80's move of gosec from a ci.yml
// job to nightly.yml's scans, and that each way of losing it is refused.
func TestGosecRunsNightly(t *testing.T) {
	t.Parallel()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	ci, nightly, scans := read("ci.yml"), read("nightly.yml"), read("scans.yml")
	if p := gosecNightlyProblems([]byte(ci), []byte(nightly), []byte(scans)); len(p) != 0 {
		t.Fatalf("the workflows themselves have problems: %v", p)
	}
	for _, c := range []struct {
		name               string
		ci, nightly, scans string
		want               string
	}{
		{"a gosec job back in ci.yml", strings.Replace(ci, "\n  gitleaks:\n", "\n  gosec:\n    runs-on: ubuntu-latest\n  gitleaks:\n", 1), nightly, scans, "ci.yml has a gosec job"},
		{"nightly without the scans call", ci, strings.Replace(nightly, "uses: ./.github/workflows/scans.yml", "uses: ./.github/workflows/other.yml", 1), scans, "nightly.yml has no scans job"},
		{"scans without make security-novuln", ci, nightly, strings.ReplaceAll(scans, "make security-novuln", "make vuln"), "no `make security-novuln` step"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.ci == ci && c.nightly == nightly && c.scans == scans {
				t.Fatal("the mutation changed nothing")
			}
			p := gosecNightlyProblems([]byte(c.ci), []byte(c.nightly), []byte(c.scans))
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// scansRunsOn is the one runs-on scans.yml's scans job may carry
// (ci-template v1.88.0): the bigdisk-docker pool, and pr-tier beside it when CI_PR_RUNNER_LABEL is pr-tier, so a scan does not
// take a merge queue runner.
const scansRunsOn = `${{ fromJSON(vars.CI_PR_RUNNER_LABEL == 'pr-tier' && '["self-hosted","linux","x64","bigdisk-docker","pr-tier"]' || '["self-hosted","linux","x64","bigdisk-docker"]') }}`

// scansRunnerProblems checks scans.yml's scans job: it runs on exactly
// scansRunsOn, and its runs-on line carries a categorised waiver.
func scansRunnerProblems(body []byte) []string {
	jobs, problem := runnerJobs(body)
	if problem != "" {
		return []string{"scans.yml: " + problem}
	}
	i := slices.IndexFunc(jobs, func(j runnerJob) bool { return j.name == "scans" })
	if i < 0 || jobs[i].runsOn == nil {
		return []string{"scans.yml has no scans job with a runs-on"}
	}
	var problems []string
	on := jobs[i].runsOn
	if on.Kind != yaml.ScalarNode || on.Value != scansRunsOn {
		problems = append(problems, "scans.yml's scans job runs on "+strconv.Quote(on.Value)+", want "+strconv.Quote(scansRunsOn))
	}
	if p := waiverProblem(on.LineComment); p != "" {
		problems = append(problems, "scans.yml's scans job "+p)
	}
	return problems
}

func TestScansRunner(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), scansWorkflowFile))
	if err != nil {
		t.Fatalf("read scans.yml: %v", err)
	}
	body := string(data)
	if p := scansRunnerProblems(data); len(p) != 0 {
		t.Fatalf("scans.yml itself has problems: %v", p)
	}
	line := "    runs-on: " + scansRunsOn + "  " + selfHostedWaiver
	for _, c := range []struct{ name, old, repl, want string }{
		{"another pool", line, strings.ReplaceAll(line, "bigdisk-docker", "bigdisk"), "runs on"},
		{"another pool without the label only", line, strings.Replace(line, `"bigdisk-docker"]`, `"bigdisk"]`, 1), "runs on"},
		{"the plain list", line, "    runs-on: [self-hosted, linux, x64, bigdisk-docker]  " + selfHostedWaiver, "runs on"},
		{"another variable", line, strings.Replace(line, "CI_PR_RUNNER_LABEL", "CI_QUEUE_RUNNER_LABEL", 1), "runs on"},
		{"without the waiver", line, "    runs-on: " + scansRunsOn + "  # ", "carries no"},
		{"a waiver with no category", line + "oversize: ", line, "names no category"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Replace(body, c.old, c.repl, 1)
			if got == body {
				t.Fatal("the mutation changed nothing")
			}
			if p := scansRunnerProblems([]byte(got)); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

func TestSelectionProblems_Mutations(t *testing.T) {
	t.Parallel()
	body := string(readCI(t))
	if p := selectionProblems([]byte(body)); len(p) != 0 {
		t.Fatalf("ci.yml itself has problems: %v", p)
	}
	for _, c := range []struct {
		name   string
		mutate func(string) string
		want   string
	}{
		{"a hosted job back on a plain label", func(b string) string { return replaceJobRunner(t, b, "race", hostedRunner) }, "job race runs on"},
		{"a Docker job reading runner", func(b string) string { return replaceJobRunner(t, b, "integration", selectionRunner) }, "job integration runs on"},
		{"the gate without its fallback", func(b string) string { return replaceJobRunner(t, b, "ci-gate", selectionRunner) }, "job ci-gate runs on"},
		{"a v1.48 limit put back", func(b string) string {
			return strings.Replace(b, "\njobs:\n", "\n  HOSTED_JOBS_PER_REPO: 12\n\njobs:\n", 1)
		}, "env HOSTED_JOBS_PER_REPO is a v1.48 limit"},
		{"the event case dropped", func(b string) string {
			return inSelectionStep(t, b, "case \"$EVENT\" in\n            push)", "case \"$EVENT:$REF\" in\n            push)")
		}, "lacks"},
		{"a tie back to hosted", func(b string) string { return strings.Replace(b, selectionTie, `[ "$SQ" -lt "$HQ" ] && pick=self`, 1) }, "lacks"},
		{"the fork guard dropped", func(b string) string { return strings.Replace(b, selectionForkGuard, "if false; then", 1) }, "lacks"},
		{"the step renamed", func(b string) string { return strings.Replace(b, "name: "+selectionStep, "name: Runner", 1) }, "preflight has no step"},
		// ci-template v1.67: the hold step first, the selection skips on held.
		{"the hold step renamed", func(b string) string { return strings.Replace(b, "name: "+holdStep, "name: Hold", 1) }, "first step is not"},
		{"the selection without its held guard", func(b string) string {
			return inSelectionStep(t, b, "if: "+selectionHeldIf, "if: ${{ true }}")
		}, "the selection step's if: is not"},
		{"the queue runner label read again", func(b string) string {
			return inSelectionStep(t, b, "          PL: ", "          QL: "+selectionQueueQL+"\n          PL: ")
		}, "reads env QL"},
		// ci-template v1.95.0: each condition of preflight's expression holds.
		{"preflight without the first-attempt condition", func(b string) string {
			return replaceJobRunner(t, b, "preflight", strings.Replace(lightPreflightRunsOn, "github.run_attempt == 1 && ", "", 1))
		}, "job preflight runs on"},
		{"preflight on a self-hosted unit in a merge_group run", func(b string) string {
			return replaceJobRunner(t, b, "preflight", strings.Replace(lightPreflightRunsOn, "github.event_name == 'pull_request'", "github.event_name == 'merge_group'", 1))
		}, "job preflight runs on"},
		// ci-template v1.97.0: each condition of CI Gate's expression holds.
		{"CI Gate back on the selection alone", func(b string) string { return replaceJobRunner(t, b, "ci-gate", selectionGate) }, "job ci-gate runs on"},
		{"CI Gate without the first-attempt condition", func(b string) string {
			return replaceJobRunner(t, b, "ci-gate", strings.Replace(gateQueueRunsOn, "github.run_attempt == 1 && ", "", 1))
		}, "job ci-gate runs on"},
		{"CI Gate on a self-hosted unit in a pull request run", func(b string) string {
			return replaceJobRunner(t, b, "ci-gate", strings.Replace(gateQueueRunsOn, "github.event_name == 'merge_group'", "github.event_name == 'pull_request'", 1))
		}, "job ci-gate runs on"},
		{"CI Gate's v1.97.0 expression on another job", func(b string) string { return replaceJobRunner(t, b, "race", gateQueueRunsOn) }, "job race runs on"},
		{"preflight without pull-requests: read", func(b string) string {
			return strings.Replace(b, "      pull-requests: read     # v1.67: the hold step reads the live PR\n", "", 1)
		}, "lacks pull-requests: read"},
		// ci-template v1.64: preflight hosted on every event, the hosted
		// default unless CI_RUNNER_POOL is balanced.
		{"preflight back on the v1.60 placement", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnPreflightRunsOn)
		}, "job preflight runs on"},
		// ci-template v1.89.1, v1.95.0: the v1.89.0 queue expression and the v1.65/v1.66 balanced expression
		// stay withdrawn.
		{"preflight back on the v1.89.0 queue expression", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnQueuePreflightRunsOn)
		}, "job preflight runs on"},
		{"preflight back on the v1.66 balanced expression", func(b string) string {
			return replaceJobRunner(t, b, "preflight", poolPreflightRunsOn)
		}, "job preflight runs on"},
		{"the hosted default dropped", func(b string) string {
			return inSelectionStep(t, b, selectionPoolGate, "if false; then")
		}, "before its event case"},
		{"the hosted default that no longer exits", func(b string) string {
			return inSelectionStep(t, b, "emit \"$HOSTED\" \"$HOSTED\"\n            exit 0\n          fi\n          # v1.52", "emit \"$HOSTED\" \"$HOSTED\"\n          fi\n          # v1.52")
		}, "does not emit the hosted label and exit"},
		// ci-template v1.86.1: another CI_RUNNER_POOL value fails the step.
		{"the CI_RUNNER_POOL value check dropped", func(b string) string {
			return inSelectionStep(t, b, "hosted | self-hosted | balanced) ;;", "hosted | self-hosted | balanced | *) ;;")
		}, "before the hosted default"},
		{"another CI_RUNNER_POOL value no longer fails", func(b string) string {
			return inSelectionStep(t, b, "(ci-template v1.86.1)\"\n              exit 1 ;;", "(ci-template v1.86.1)\"\n              exit 0 ;;")
		}, "does not fail with an ::error::"},
		{"POOL read from another variable", func(b string) string {
			return inSelectionStep(t, b, "POOL: "+selectionPoolEnv, "POOL: ${{ vars.CI_RUNNER_POOL_X }}")
		}, "env POOL is not"},
		// DS-10475: no event but a push to main and a same-repository
		// pull request may leave the hosted path.
		{"the push/main condition dropped", func(b string) string {
			return inSelectionStep(t, b, selectionMainGuard, "if false; then")
		}, "lacks"},
		{"a schedule run let through with the push", func(b string) string {
			// v1.88.0: anchored on the event case's own `push)` arm; the
			// runner label case before it has a `...|push)` arm too.
			return inSelectionStep(t, b, "            push)\n", "            push|schedule)\n")
		}, "event case has the arms"},
		{"a workflow_dispatch run let through", func(b string) string {
			// v1.86.1: anchored on the event case's own `*)` arm; the
			// CI_RUNNER_POOL value check before it has a `*)` arm too.
			return inSelectionStep(t, b, "            *)\n              hosted_only ", "            workflow_dispatch) ;;\n            *)\n              hosted_only ")
		}, "event case has the arms"},
		{"pull_request_target let through with the fork check", func(b string) string {
			return inSelectionStep(t, b, "pull_request)\n", "pull_request|pull_request_target)\n")
		}, "event case has the arms"},
		// v1.66: a merge_group run off its queue ref stays hosted.
		{"the merge_group queue-ref guard dropped", func(b string) string {
			return inSelectionStep(t, b, "refs/heads/gh-readonly-queue/*) ;;\n", "refs/heads/gh-readonly-queue/* | *) ;;\n")
		}, "lacks"},
		{"the other events no longer hosted", func(b string) string {
			return inSelectionStep(t, b, "*)\n              hosted_only ", "*)\n              : hosted_only ")
		}, "lacks"},
		// ci-template v1.81: only the failure-issue job calling exactly
		// failure-issue.yml, with no runner, skips the selection.
		{"failure-issue calling another workflow", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: ./.github/workflows/scans.yml\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"failure-issue on a runner", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: bigdisk\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"failure-issue with steps", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    steps:\n      - run: echo\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"another job calling failure-issue.yml", func(b string) string {
			return strings.Replace(b, "\n  failure-issue:\n", "\n  failure-issue-x:\n", 1)
		}, "job failure-issue-x has no v1.48 runner"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			mutated := c.mutate(body)
			if mutated == body {
				t.Fatal("the mutation changed nothing")
			}
			p := selectionProblems([]byte(mutated))
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// TestRunnerProblems_Mutations shows that runnerProblems reports each
// regression of ci.yml's runners, and accepts a categorised waiver.
func TestRunnerProblems_Mutations(t *testing.T) {
	t.Parallel()
	body := string(readCI(t))
	if p := runnerProblems([]byte(body)); len(p) != 0 {
		t.Fatalf("ci.yml itself has problems: %v", p)
	}
	lint := func(runsOn string) func(string) string {
		return func(b string) string { return replaceJobRunner(t, b, "lint", runsOn) }
	}
	guarded := func(mutate func(string) string) func(string) string {
		return func(b string) string { return replaceJobIf(t, mutate(b), "lint", "${{ "+sameRepoExpr+" }}") }
	}
	const split = `${{ ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON('["self-hosted","linux","x64","bigdisk-docker"]') || 'ubuntu-latest' }}`
	for _, c := range []struct {
		name   string
		mutate func(string) string
		want   string // "" when the mutation is allowed
	}{
		{"a job sent to a self-hosted label", lint("bigdisk"), "job lint runs on \"bigdisk\" and carries no"},
		{"a job sent to a self-hosted label list", lint("[self-hosted, linux, x64, bigdisk]"), "job lint runs on a label list"},
		{"the event expression put back", func(b string) string {
			return replaceJobRunner(t, b, "race", split+"  "+selfHostedWaiver+"oversize: measured 24.2 GB")
		}, "job race runs on an expression"},
		{"preflight's withdrawn expression on another job", lint(withdrawnPreflightRunsOn), "job lint runs on an expression"},
		{"gitleaks' v1.80 expression on another job", func(b string) string {
			return replaceJobIf(t, lint(gitleaksRunsOn)(b), "lint", gitleaksIfPrefix+"needs.preflight.outputs.verdict == 'run' }}")
		}, "job lint runs on an expression"},
		{"gitleaks' v1.89.0 expression on another job", func(b string) string {
			return replaceJobIf(t, lint(withdrawnQueueGitleaksRunsOn)(b), "lint", gitleaksIfPrefix+"needs.preflight.outputs.verdict == 'run' }}")
		}, "job lint runs on an expression"},
		{"gitleaks on a queue unit in a pull request run", func(b string) string {
			return replaceJobRunner(t, b, "gitleaks", strings.Replace(withdrawnQueueGitleaksRunsOn, "merge_group", "pull_request", 1))
		}, "job gitleaks runs on an expression"},
		{"gitleaks back on its v1.89.0 expression", func(b string) string {
			return replaceJobRunner(t, b, "gitleaks", withdrawnQueueGitleaksRunsOn)
		}, "job gitleaks runs on an expression"},
		{"preflight's v1.95.0 expression on another job", lint(lightPreflightRunsOn), "job lint runs on an expression"},
		{"CI Gate's v1.97.0 expression on another job", lint(gateQueueRunsOn), "job lint runs on an expression"},
		{"preflight's v1.95.0 expression without the same-repository condition", func(b string) string {
			return replaceJobRunner(t, b, "preflight", strings.Replace(lightPreflightRunsOn, "github.event.pull_request.head.repo.full_name == github.repository && ", "", 1))
		}, "job preflight runs on an expression"},
		{"preflight's v1.89.0 expression on another job", lint(withdrawnQueuePreflightRunsOn), "job lint runs on an expression"},
		{"preflight back on its v1.89.0 expression", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnQueuePreflightRunsOn)
		}, "job preflight runs on an expression"},
		{"preflight on a queue unit in a pull request run", func(b string) string {
			return replaceJobRunner(t, b, "preflight", strings.Replace(withdrawnQueuePreflightRunsOn, "merge_group", "pull_request", 1))
		}, "job preflight runs on an expression"},
		{"preflight on another runner label in the list", func(b string) string {
			return replaceJobRunner(t, b, "preflight", strings.Replace(withdrawnQueuePreflightRunsOn, `"merge-queue"]`, `"pr-tier"]`, 1))
		}, "job preflight runs on an expression"},
		{"gitleaks on a push as well", func(b string) string {
			return replaceJobIf(t, b, "gitleaks", "${{ !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' }}")
		}, "job gitleaks runs on an expression"},
		{"gitleaks on another fallback label", func(b string) string {
			return replaceJobRunner(t, b, "gitleaks", `${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}`)
		}, "job gitleaks runs on an expression"},
		{"preflight's v1.65 expression on another job", lint(poolPreflightRunsOn), "job lint runs on an expression"},
		{"preflight's withdrawn expression back on preflight", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnPreflightRunsOn)
		}, "job preflight runs on an expression"},
		{"the Gitea release arm put back", func(b string) string {
			return replaceJobRunner(t, b, "sdkjs", `${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'release' }}`)
		}, "job sdkjs runs on an expression"},
		{"a bare waiver", lint("bigdisk  " + selfHostedWaiver + "needs a big disk"), "names no category"},
		{"a credential waiver", lint("bigdisk  " + selfHostedWaiver + "credential: the token is here"), "credential: waiver"},
		{"a waiver with an empty reason", lint("bigdisk  " + selfHostedWaiver + "hardware: "), "hardware: waiver with an empty reason"},
		{"a waiver with an empty oversize reason", lint("bigdisk  " + selfHostedWaiver + "oversize:"), "oversize: waiver with an empty reason"},
		{"a waiver with neither category nor reason", lint("bigdisk  " + selfHostedWaiver), "names no category"},
		{"a hardware waiver is allowed", guarded(lint("gpu  " + selfHostedWaiver + "hardware: needs the GPU host")), ""},
		{"an oversize waiver is allowed", guarded(lint("bigdisk  " + selfHostedWaiver + "oversize: measured 40 GB of disk")), ""},
		// CI audit item 2: image reads the selection now, so the
		// self-hosted fork-guard cases pin lint to an oversize label first.
		{"a self-hosted job without the fork guard", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 24.2 GB")(b), "lint", docsOnlyGuardedIf)
		}, "job lint: self-hosted runner without the fork guard"},
		{"a self-hosted job on bigdisk-docker without the fork guard", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 40 GB of disk")(b), "lint", "${{ github.event_name != 'schedule' }}")
		}, "job lint: self-hosted runner without the fork guard"},
		{"a self-hosted job with only the fork guard is allowed", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 24.2 GB")(b), "lint", "${{ "+sameRepoExpr+" }}")
		}, ""},
		// ci-template v1.81: the failure-issue exemption is exactly that job,
		// calling exactly failure-issue.yml, with no runs-on and no steps.
		{"failure-issue calling another workflow", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: ./.github/workflows/scans.yml\n", 1)
		}, "job failure-issue has no runs-on"},
		{"failure-issue renamed", func(b string) string {
			return strings.Replace(b, "\n  failure-issue:\n", "\n  failure-issue-x:\n", 1)
		}, "job failure-issue-x has no runs-on"},
		{"failure-issue with steps of its own", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    steps:\n      - run: echo\n", 1)
		}, "job failure-issue has no runs-on"},
		{"failure-issue on a self-hosted runner", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: bigdisk\n", 1)
		}, "job failure-issue runs on \"bigdisk\" and carries no"},
		{"failure-issue on an expression", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: ${{ vars.X || 'bigdisk' }}\n", 1)
		}, "job failure-issue runs on an expression"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			mutated := c.mutate(body)
			if mutated == body {
				t.Fatal("the mutation changed nothing")
			}
			p := runnerProblems([]byte(mutated))
			if c.want == "" {
				if len(p) != 0 {
					t.Fatalf("want no problem, got %v", p)
				}
				return
			}
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// TestRunnerProblems_Unparsable shows a broken or empty workflow is reported.
func TestRunnerProblems_Unparsable(t *testing.T) {
	for in, want := range map[string]string{"jobs: [": "does not parse", "on: push\n": "has no jobs"} {
		if p := runnerProblems([]byte(in)); len(p) != 1 || !strings.Contains(p[0], want) {
			t.Errorf("runnerProblems(%q) = %v; want one problem containing %q", in, p, want)
		}
	}
}

// replaceJobRunner replaces the runs-on line of job in the workflow text.
func replaceJobRunner(t *testing.T, body, job, runsOn string) string {
	t.Helper()
	start := strings.Index(body, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("ci.yml has no job %s", job)
	}
	i := strings.Index(body[start:], "    runs-on: ") + start
	end := strings.Index(body[i:], "\n") + i
	return body[:i] + "    runs-on: " + runsOn + body[end:]
}

// inSelectionStep replaces the first old after the selection step's name in
// the ci.yml body with repl.
func inSelectionStep(t *testing.T, body, old, repl string) string {
	t.Helper()
	start := strings.Index(body, "name: "+selectionStep)
	if start < 0 {
		t.Fatalf("ci.yml has no step %q", selectionStep)
	}
	if !strings.Contains(body[start:], old) {
		t.Fatalf("the selection step has no %q", old)
	}
	return body[:start] + strings.Replace(body[start:], old, repl, 1)
}

// replaceJobIf sets (or adds) the job-level if: of job in the ci.yml body.
func replaceJobIf(t *testing.T, body, job, cond string) string {
	t.Helper()
	start := strings.Index(body, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("ci.yml has no job %s", job)
	}
	lines := strings.Split(body[start+1:], "\n")
	for k, l := range lines[1:] {
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			break // the next job
		}
		if strings.HasPrefix(l, "    if: ") {
			lines[k+1] = "    if: " + cond
			return body[:start+1] + strings.Join(lines, "\n")
		}
	}
	// No job-level if: yet, so add one under the job name.
	return body[:start+1] + lines[0] + "\n    if: " + cond + "\n" + strings.Join(lines[1:], "\n")
}
