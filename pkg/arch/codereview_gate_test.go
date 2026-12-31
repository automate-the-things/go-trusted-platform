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
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	codeReviewWorkflowFile = ".github/workflows/code-review.yml"

	// codeReviewVerdictRead marks the approval gate's run script: its read
	// of the head's reviews, which approval_of turns into the allowlisted
	// verdict on the head (code-review v5.16.0, ruling 590).
	codeReviewVerdictRead = `reviews=$(get_all "/pulls/$PR_NUM/reviews?")`
	codeReviewVerdictCase = `case "$verdict"`
	codeReviewLabelsRead  = `.labels | if type == "array" then .[].name`
	codeReviewOwnerHold   = `needs-owner`

	// The norunner job (code-review v5.19.0) passes the required context on
	// an approval of the head while the codex runner is absent (the re-run
	// after a Claude approval): holds() reads the live labels and refuses
	// needs-owner before its own verdict case.
	codeReviewNorunnerVerdictCase = `case "$(jq -r '.state' <<<"$decided")" in`
	codeReviewNorunnerLabelsRead  = `jq -e '.labels | type == "array"' <<<"$pr"`
)

// codeReviewGateJobs are the jobs that carry the approval gate step since
// code-review v5.13.0: the codex job (`review`) runs the gate as its last
// step for a head in this repository, and the hosted `gate` job runs the same
// script for every other event. Both copies post the same verdict, so both are
// pinned here. v5.19.0 adds `norunner`: while the codex runner is absent it
// posts the same context and passes on an approval of the head, so its
// approval read is pinned too.
var codeReviewGateJobs = []string{"review", "gate", "norunner"}

// codeReviewGateWorkflowEnv lists the workflow-level env the gate script reads
// (v5.12.14 to v5.12.17): the non-code path list, the trusted-author test and
// the row and fix branch patterns; since v5.14.7 also the paths that are never
// no-code (REVIEWED_PATHS, CONFIG_ONLY_EXCLUDE), without which the gate fails;
// since v5.19.0 the sensitive-path tests and the head approval
// (SENSITIVE_REPO_SH, HEAD_APPROVAL_JQ, SENSITIVE_PATHS, SENSITIVE_WORDS,
// SENSITIVE_PARTS, TENANT_APPROVER_ID); since v5.20.0 the status comment
// (CR_NOTICE_SH, which norunner evals), since v5.20.1 the skip causes both
// gates eval (CR_SKIP_SH) and the fallback-marker reader norunner evals
// (CR_FALLBACK_SH).
var codeReviewGateWorkflowEnv = []string{"NON_CODE_PATHS", "ROW_BRANCH", "FIX_BRANCH", "TRUSTED_AUTHORS", "TRUSTED_PR", "REVIEWED_PATHS", "CONFIG_ONLY_EXCLUDE",
	"SENSITIVE_REPO_SH", "HEAD_APPROVAL_JQ", "SENSITIVE_PATHS", "SENSITIVE_WORDS", "SENSITIVE_PARTS", "TENANT_APPROVER_ID",
	"CR_NOTICE_SH", "CR_SKIP_SH", "CR_FALLBACK_SH", "CR_STATUS_SH", "NOT_CODE_SH"}

// codeReviewGateStepEnv is the env each gate job gives its step: the codex
// and hosted gates read this run's scope and review results and the head
// branch; norunner reads the event's action and label and the default branch.
var codeReviewGateStepEnv = map[string][]string{
	"review":   {"HEAD_REF", "SCOPE_RESULT", "REVIEW_RESULT", "GH_API_TOKEN"},
	"gate":     {"HEAD_REF", "SCOPE_RESULT", "REVIEW_RESULT", "GH_API_TOKEN"},
	"norunner": {"GH_API_TOKEN", "EVENT_ACTION", "EVENT_LABEL", "DEFAULT_BRANCH", "ROUTE_REVIEWER", "SCOPE_RESULT", "SCOPE"},
}

// codeReviewGateMarkers is each gate job's live label read and verdict case.
var codeReviewGateMarkers = map[string]struct{ labels, verdict string }{
	"review":   {codeReviewLabelsRead, codeReviewVerdictCase},
	"gate":     {codeReviewLabelsRead, codeReviewVerdictCase},
	"norunner": {codeReviewNorunnerLabelsRead, codeReviewNorunnerVerdictCase},
}

// loadCodeReviewGateSteps returns the approval gate's steps of
// code-review.yml by job, each Env the environment the runner gives it: the
// workflow's env, overridden by the job's, overridden by the step's. It fails
// unless exactly one gate step is in each of codeReviewGateJobs, in file
// order, and each has the env it reads.
func loadCodeReviewGateSteps(t *testing.T) map[string]ciStep {
	t.Helper()
	wf := loadCIWorkflow(t, repoRoot(t), codeReviewWorkflowFile)
	wfEnv := map[string]string{}
	if env := mappingValue(wf.Doc, "env"); env != nil {
		require.Equal(t, yaml.MappingNode, env.Kind, "code-review.yml's env is not a mapping")
		for i := 0; i+1 < len(env.Content); i += 2 {
			wfEnv[env.Content[i].Value] = env.Content[i+1].Value
		}
	}
	found := map[string]ciStep{}
	var jobs []string
	for _, j := range wf.Jobs {
		for _, s := range j.Steps {
			if strings.Contains(s.Run, codeReviewVerdictRead) {
				env := maps.Clone(wfEnv)
				maps.Copy(env, j.Env)
				maps.Copy(env, s.Env)
				s.Env = env
				found[j.ID] = s
				jobs = append(jobs, j.ID)
			}
		}
	}
	require.Equal(t, codeReviewGateJobs, jobs, "code-review.yml's approval gate steps are not one in each of %v", codeReviewGateJobs)
	for _, id := range codeReviewGateJobs {
		s := found[id]
		for _, k := range codeReviewGateWorkflowEnv {
			require.NotEmpty(t, s.Env[k], "the %s gate step at line %d gets no %s", id, s.RunLine, k)
		}
		for _, k := range codeReviewGateStepEnv[id] {
			require.NotEmpty(t, s.Env[k], "the %s gate step at line %d sets no %s", id, s.RunLine, k)
		}
	}
	return found
}

// loadCodeReviewGateStep returns the hosted gate job's copy of the approval
// gate step, after it checks that the codex job's copy runs the same script:
// the two post one context, so a fix made in one copy only is caught here.
func loadCodeReviewGateStep(t *testing.T) ciStep {
	t.Helper()
	steps := loadCodeReviewGateSteps(t)
	require.Equal(t, steps["gate"].Run, steps["review"].Run, "the review job's gate step runs another script than the gate job's")
	return steps["gate"]
}

// The gate owns the required Code Review (codex) context, so an approval
// that is already on the head must not pass it while the PR is on owner
// hold: the gate reads the live labels and checks the holds in holds()
// (v5.12.11), which it calls before it accepts the verdict (Codex P1, #1921).
// v5.19.0's norunner job posts the same context, so it is held to the same
// order through its own label read and verdict case.
func TestCodeReviewGateReadsTheLiveLabelsBeforeTheVerdict(t *testing.T) {
	for id, step := range loadCodeReviewGateSteps(t) {
		m := codeReviewGateMarkers[id]
		checkGateLabelOrder(t, id, step.Run, m.labels, m.verdict)
	}
}

// checkGateLabelOrder fails unless one gate script reads the live labels
// (labelsRead) and checks the owner hold before its verdict case
// (verdictCase).
func checkGateLabelOrder(t *testing.T, job, run, labelsRead, verdictCase string) {
	t.Helper()
	// v5.12.8 dropped the gate's twin-review wait: the gate reads the twins
	// without waiting, so only the order labels -> hold -> verdict is pinned.
	verdict := strings.Index(run, verdictCase)
	require.GreaterOrEqual(t, verdict, 0, "the %s gate has no verdict case", job)
	labels := strings.Index(run, labelsRead)
	require.GreaterOrEqual(t, labels, 0, "the %s gate never reads the PR's live labels", job)
	require.Less(t, labels, verdict, "the %s gate reads the labels after it accepts the verdict", job)
	hold := strings.Index(run[labels:], codeReviewOwnerHold)
	require.GreaterOrEqual(t, hold, 0, "the %s gate does not check the labels for %s", job, codeReviewOwnerHold)
	require.Less(t, labels+hold, verdict, "the %s gate checks %s after it accepts the verdict", job, codeReviewOwnerHold)
}

// fakeForgeCurl answers the gate's API reads from canned bodies: one code
// file, the head as the live head, a same-repository PR by a trusted author,
// an APPROVED review by the reviewer on the head (or the reviews in
// $FAKE_REVIEWS), and the labels in $FAKE_LABELS. code-review v5.19.0 also
// reads the live PR's changed_files, the count of its files, and the default
// branch's .github/sensitive-paths, which this repository has none of (404).
// Any later page is empty.
const fakeForgeCurl = `#!/usr/bin/env bash
out= url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-w|-H|--proto|--max-time|--retry) [ "$1" = -o ] && out=$2; shift 2 ;;
    *) url=$1; shift ;;
  esac
done
path=${url#"$REPO_API"}
# FAKE_FAIL, a glob on the path, makes the forge answer HTTP 500.
if [ -n "${FAKE_FAIL:-}" ] && [[ $path == $FAKE_FAIL ]]; then
  printf '{"message":"boom"}' >"$out"
  printf 500
  exit 0
fi
files=${FAKE_FILES:-'[{"filename":"pkg/x/x.go"}]'}
changed=$(jq length <<<"$files")
case "$path" in
  "/contents/.github/sensitive-paths?"*)
    printf '{"message":"Not Found"}' >"$out"
    printf 404
    exit 0 ;;
  # The live PR: its head (in FAKE_HEAD_REPO, this repository o/r by
  # default), its base (FAKE_BASE_REF, the run's BASE_REF by default), its
  # author (FAKE_AUTHOR, a trusted agent by default) and its labels.
  "/pulls/$PR_NUM")
    body="{\"head\":{\"sha\":\"$EVENT_SHA\",\"repo\":{\"full_name\":\"${FAKE_HEAD_REPO:-o/r}\"}},\"base\":{\"ref\":\"${FAKE_BASE_REF:-$BASE_REF}\",\"repo\":{\"full_name\":\"o/r\"}},\"user\":{\"login\":\"${FAKE_AUTHOR:-row-agent[bot]}\"},\"labels\":$FAKE_LABELS,\"changed_files\":$changed}" ;;
  # Gitea's issue labels are not paginated: every page is the full list.
  "/issues/$PR_NUM/labels?"*) body=$FAKE_LABELS ;;
  *page=1)
    case "$path" in
      "/pulls/$PR_NUM/files?"*) body=$files ;;
      "/pulls/$PR_NUM/reviews?"*)
        [ -z "${FAKE_REVIEWS:-}" ] || { printf '%s' "$FAKE_REVIEWS" >"$out"; printf 200; exit 0; }
        body="[{\"id\":1,\"state\":\"APPROVED\",\"user\":{\"login\":\"$REVIEWER\"},\"commit_id\":\"$EVENT_SHA\",\"submitted_at\":\"2026-11-15T00:00:00Z\"}]" ;;
      *) echo "fake curl: unexpected $path" >&2; exit 22 ;;
    esac ;;
  *) body='[]' ;;
esac
printf '%s' "$body" >"$out"
printf 200
`

func TestCodeReviewGateRefusesAnApprovalOnOwnerHold(t *testing.T) {
	t.Parallel()
	step := loadCodeReviewGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("the gate script needs jq")
	}
	bin := t.TempDir()
	require.NoError(t, writeExecutable(filepath.Join(bin, "curl"), []byte(fakeForgeCurl), 0o755))

	const docsOnly = `[{"filename":"docs/x.md"}]`
	// v5.14.7: a workflow file matches REVIEWED_PATHS, so it is never a
	// no-code change, even by a trusted author in this repository; it needs
	// the reviewer's approval of the head (or the config-only approval, which
	// the GitHub forge alone reads).
	const ciOnly = `[{"filename":".github/workflows/ci.yml"}]`
	const scriptOnly = `[{"filename":"scripts/x.sh"}]`
	const rowBranch, topicBranch = "row/12-gate", "topic/gate"
	const changesRequested = `[{"id":1,"state":"CHANGES_REQUESTED","user":{"login":"codex"},"commit_id":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","submitted_at":"2026-11-15T00:00:00Z"}]`
	// v5.19.0 (B1): a sensitive path (.github/ among them) passes only with
	// the Tenant's approval of the head beside the reviewer's.
	const tenantApproved = `[{"id":1,"state":"APPROVED","user":{"login":"codex"},"commit_id":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","submitted_at":"2026-11-15T00:00:00Z"},` +
		`{"id":2,"state":"APPROVED","user":{"login":"tenant-agent[bot]","id":353751782,"type":"Bot"},"commit_id":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","submitted_at":"2026-11-15T00:00:01Z"}]`
	// jobs is this run's scope and review jobs' results. The zero value is
	// a run whose jobs succeeded.
	type jobs struct{ scopeResult, reviewResult string }
	// pr is the live PR's head branch, head repository and author; the
	// zero value is a row branch in this repository by a trusted agent.
	type pr struct{ headRef, headRepo, author string }
	cases := []struct {
		name     string
		labels   string
		files    string // FAKE_FILES: the PR's files; code by default
		base     string // FAKE_BASE_REF: the live base; the run's BASE_REF by default
		fail     string // FAKE_FAIL: the path glob the forge answers HTTP 500
		jobs     jobs
		pr       pr
		reviews  string // FAKE_REVIEWS: the reviews; an approval of the head by default
		wantPass bool
		wantOut  string
	}{
		// The labels come from the live PR, so a forge whose labels
		// endpoint is not paginated (Gitea) never loops (Codex P1, #1921).
		{"an approval without the hold", `[{"name":"code-review"},{"name":"task:ready"}]`, "", "", "", jobs{}, pr{}, "", true, "codex approved"},
		{"an approval on owner hold", `[{"name":"code-review"},{"name":"needs-owner"}]`, "", "", "", jobs{}, pr{}, "", false, "on hold (needs-owner)"},
		// v5.14.4 (owner decision 12-01): needs-owner is the only hold;
		// needs-coordinator and do-not-finish hold nothing, so an approval
		// of the head on such a PR passes.
		{"an approval on a needs-coordinator PR", `[{"name":"code-review"},{"name":"needs-coordinator"}]`, "", "", "", jobs{}, pr{}, "", true, "codex approved"},
		{"an approval on a do-not-finish PR", `[{"name":"code-review"},{"name":"do-not-finish"}]`, "", "", "", jobs{}, pr{}, "", true, "codex approved"},
		{"an approval on owner hold beside needs-coordinator", `[{"name":"needs-coordinator"},{"name":"needs-owner"}]`, "", "", "", jobs{}, pr{}, "", false, "on hold (needs-owner)"},
		{"a code change with no approval", `[{"name":"code-review"}]`, "", "", "", jobs{}, pr{}, `[]`, false, "no codex approval"},
		{"a code change with changes requested", `[{"name":"code-review"}]`, "", "", "", jobs{}, pr{}, changesRequested, false, "codex requested changes"},
		// v5.12.14: no code changed on a trusted PR needs no review; the
		// same change from an untrusted author or a fork still needs the
		// reviewer's approval of the head.
		{"a docs-only change by a trusted author", `[]`, docsOnly, "", "", jobs{}, pr{}, `[]`, false, "no codex approval"},
		{"a CI-only change by a trusted author", `[]`, ciOnly, "", "", jobs{}, pr{}, `[]`, false, "no codex approval"},
		{"an approved CI-only change by a trusted author", `[]`, ciOnly, "", "", jobs{}, pr{}, "", false, "touches a sensitive path"},
		{"a CI-only change approved by the reviewer and the Tenant", `[]`, ciOnly, "", "", jobs{}, pr{}, tenantApproved, true, "codex approved"},
		{"a docs-only change by an untrusted author", `[]`, docsOnly, "", "", jobs{}, pr{author: "someone"}, `[]`, false, "no codex approval"},
		{"an approved docs-only change by an untrusted author", `[]`, docsOnly, "", "", jobs{}, pr{author: "someone"}, "", true, "codex approved"},
		{"a docs-only change from a fork", `[]`, docsOnly, "", "", jobs{}, pr{headRepo: "fork/r"}, `[]`, false, "no codex approval"},
		{"a script-only change with no approval", `[]`, scriptOnly, "", "", jobs{}, pr{}, `[]`, false, "no codex approval"},
		// v5.12.15 to v5.12.17: code is reviewed only on a SPEC row PR, a
		// same-repository fix/ or revert/ branch, or a main-fix PR.
		{"an approved code change on a topic branch", `[{"name":"code-review"}]`, "", "", "", jobs{}, pr{headRef: topicBranch}, "", true, "codex approved"},
		{"an approved code change on a main-fix PR", `[{"name":"main-fix"}]`, "", "", "", jobs{}, pr{headRef: topicBranch}, "", true, "codex approved"},
		{"an approved code change on a fix branch", `[]`, "", "", "", jobs{}, pr{headRef: "fix/gate-x"}, "", true, "codex approved"},
		{"an approved code change on a fork's fix branch", `[]`, "", "", "", jobs{}, pr{headRef: "fix/gate-x", headRepo: "fork/r"}, "", true, "codex approved"},
		// A PR retargeted while the run waited never passes on the old
		// base's exempt diff or approval (Codex P1, #1921).
		{"a retargeted docs-only change", `[]`, docsOnly, "release", "", jobs{}, pr{}, "", false, "retargeted from main to release"},
		{"a retargeted approved change", `[{"name":"code-review"}]`, "", "release", "", jobs{}, pr{}, "", false, "retargeted from main to release"},
		// A failed page request fails the gate: it never ends the listing
		// as if the list were complete (Codex P1, #1921).
		{"a failed live PR read", `[{"name":"code-review"}]`, "", "", "/pulls/7", jobs{}, pr{}, "", false, "answered HTTP 500"},
		{"a failed later reviews page", `[{"name":"code-review"}]`, "", "", "/pulls/7/reviews?*page=2", jobs{}, pr{}, "", false, "answered HTTP 500"},
		// v5.12.1: this run's review job failed (a requested round that
		// ended red), so the approval already on the head is not reused;
		// v5.12.12: nor when it was cancelled.
		{"an approval after this run's review failed", `[{"name":"code-review"}]`, "", "", "", jobs{reviewResult: "failure"}, pr{}, "", false, "review job failed"},
		{"an approval after this run's review was cancelled", `[{"name":"code-review"}]`, "", "", "", jobs{reviewResult: "cancelled"}, pr{}, "", false, "review job was cancelled"},
		// v5.12.2: a scope job that failed or was cancelled ran no review,
		// so the approval already on the head is not reused.
		{"an approval after the scope job failed", `[{"name":"code-review"}]`, "", "", "", jobs{scopeResult: "failure"}, pr{}, "", false, "scope job ended failure"},
		{"an approval after the scope job was cancelled", `[{"name":"code-review"}]`, "", "", "", jobs{scopeResult: "cancelled"}, pr{}, "", false, "scope job ended cancelled"},
		// v5.12.11: a hold refuses an exempt change too (DS-10102).
		{"a docs-only change on owner hold", `[{"name":"needs-owner"}]`, docsOnly, "", "", jobs{}, pr{}, "", false, "on hold (needs-owner)"},
		{"a docs-only change on a needs-coordinator PR", `[{"name":"needs-coordinator"}]`, docsOnly, "", "", jobs{}, pr{}, "", true, "codex approved"},
		{"a CI-only change on owner hold", `[{"name":"needs-owner"}]`, ciOnly, "", "", jobs{}, pr{}, `[]`, false, "on hold (needs-owner)"},
		{"a CI-only change on a needs-coordinator PR", `[{"name":"needs-coordinator"}]`, ciOnly, "", "", jobs{}, pr{}, `[]`, false, "no codex approval"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// A gate that loops on a page fails here, not at the job timeout.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, "-eo", "pipefail", "-c", step.Run)
			cmd.WaitDelay = time.Second
			cmd.Dir = t.TempDir()
			// Gitea mode: no twin-review wait, so no Actions reads.
			cmd.Env = []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"FORGE=gitea",
				"REVIEWER=codex",
				"REPO_API=http://forge.example.invalid/api/v1/repos/o/r",
				"PR_NUM=7",
				"EVENT_SHA=" + strings.Repeat("a", 40),
				"BASE_SHA=" + strings.Repeat("b", 40),
				"BASE_REF=main",
				"GH_API_TOKEN=x",
				// v5.19.0: the default branch, whose .github/sensitive-paths
				// the gate reads.
				"CR_DEFAULT_BRANCH=main",
				"HEAD_REF=" + or(tc.pr.headRef, rowBranch),
				// code-review v5.12.1 and v5.12.2: the scope job and this run's
				// review job.
				"SCOPE_RESULT=" + or(tc.jobs.scopeResult, "success"),
				"REVIEW_RESULT=" + or(tc.jobs.reviewResult, "success"),
				"FAKE_REVIEWS=" + tc.reviews,
				"FAKE_LABELS=" + tc.labels,
				"FAKE_FILES=" + tc.files,
				"FAKE_BASE_REF=" + tc.base,
				"FAKE_FAIL=" + tc.fail,
				"FAKE_HEAD_REPO=" + tc.pr.headRepo,
				"FAKE_AUTHOR=" + tc.pr.author,
			}
			// The non-code list, the trusted-author test and the branch
			// patterns are the workflow's own (v5.12.14 to v5.12.17), so a
			// path or a branch reaches the gate exactly as it does in a run.
			for _, k := range codeReviewGateWorkflowEnv {
				cmd.Env = append(cmd.Env, k+"="+step.Env[k])
			}
			out, runErr := cmd.CombinedOutput()
			require.NoError(t, ctx.Err(), "the gate did not finish:\n%s", out)
			if tc.wantPass {
				require.NoError(t, runErr, string(out))
				require.Contains(t, string(out), tc.wantOut)
				return
			}
			var exitErr *exec.ExitError
			require.ErrorAs(t, runErr, &exitErr, "the gate passed:\n%s", out)
			require.Contains(t, string(out), tc.wantOut, string(out))
		})
	}
}

// v5.19.0's norunner job posts the required context while the codex runner
// is absent and passes it on an approval of the head (the re-run after a
// Claude approval), so an owner hold must refuse it there too.
func TestCodeReviewNorunnerRefusesAnApprovalOnOwnerHold(t *testing.T) {
	t.Parallel()
	step := loadCodeReviewGateSteps(t)["norunner"]
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("the norunner script needs jq")
	}
	bin := t.TempDir()
	require.NoError(t, writeExecutable(filepath.Join(bin, "curl"), []byte(fakeForgeCurl), 0o755))

	const docsOnly = `[{"filename":"docs/x.md"}]`
	cases := []struct {
		name     string
		labels   string
		files    string // FAKE_FILES: the PR's files; code by default
		fail     string // FAKE_FAIL: the path glob the forge answers HTTP 500
		wantPass bool
		wantOut  string
	}{
		{"an approval without the hold", `[{"name":"code-review"},{"name":"task:ready"}]`, "", "", true, "codex approved"},
		{"an approval on owner hold", `[{"name":"code-review"},{"name":"needs-owner"}]`, "", "", false, "on hold (needs-owner)"},
		{"an approval on owner hold beside needs-coordinator", `[{"name":"needs-coordinator"},{"name":"needs-owner"}]`, "", "", false, "on hold (needs-owner)"},
		{"an approved docs-only change on owner hold", `[{"name":"needs-owner"}]`, docsOnly, "", false, "on hold (needs-owner)"},
		{"a failed live PR read", `[{"name":"code-review"}]`, "", "/pulls/7", false, "cannot read /pulls/7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, "-eo", "pipefail", "-c", step.Run)
			cmd.WaitDelay = time.Second
			cmd.Dir = t.TempDir()
			cmd.Env = []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"REVIEWER=codex",
				"REPO_API=http://forge.example.invalid/api/v1/repos/o/r",
				"PR_NUM=7",
				"EVENT_SHA=" + strings.Repeat("a", 40),
				"BASE_REF=main",
				"GH_API_TOKEN=x",
				"CR_DEFAULT_BRANCH=main",
				// The norunner job's own env: the event and the default branch.
				"EVENT_ACTION=synchronize",
				"EVENT_LABEL=",
				"DEFAULT_BRANCH=main",
				// v5.20.0: the review route (the runner job's outputs) and the
				// scope job's result and outputs: a SPEC row code change, on
				// the Codex route.
				"ROUTE_REVIEWER=codex",
				"ROUTE_CLAUDE_MODEL=claude-opus-5-5",
				"ROUTE_CLAUDE_EFFORT=",
				"ROUTE_ACCOUNT=",
				"SCOPE_RESULT=success",
				`SCOPE={"skip":"false","code":"true","row":"true","trusted":"true","deps":"false","config":"false"}`,
				"GITHUB_REPOSITORY=o/r",
				"FAKE_REVIEWS=",
				"FAKE_LABELS=" + tc.labels,
				"FAKE_FILES=" + tc.files,
				"FAKE_BASE_REF=",
				"FAKE_FAIL=" + tc.fail,
				"FAKE_HEAD_REPO=",
				"FAKE_AUTHOR=",
			}
			for _, k := range codeReviewGateWorkflowEnv {
				cmd.Env = append(cmd.Env, k+"="+step.Env[k])
			}
			out, runErr := cmd.CombinedOutput()
			require.NoError(t, ctx.Err(), "the norunner step did not finish:\n%s", out)
			if tc.wantPass {
				require.NoError(t, runErr, string(out))
				require.Contains(t, string(out), tc.wantOut)
				return
			}
			var exitErr *exec.ExitError
			require.ErrorAs(t, runErr, &exitErr, "the norunner step passed:\n%s", out)
			require.Contains(t, string(out), tc.wantOut, string(out))
		})
	}
}

// or returns v, or def when v is empty.
func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
