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
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The pull request scope of the Go-only jobs (#2896): a pull request run that
// is not ci:full skips lint, vet, build-go, race, coverage and
// template-harness when its diff changes only web/ files no Go file names
// (preflight's go_paths). The merge queue must still run them: a merge_group
// run never reads the scope, and a pull request run that skipped a job never
// proves that job for the queue (ci-template v1.80's MQ_PROOF_JOBS).

const (
	// goSelEnv is the gate's rendering of preflight's go_paths: the gate lets
	// a Go-only job's skip through only when it reads exactly `false`.
	goSelEnv      = "GO_SEL"
	goSelEnvValue = "${{ needs.preflight.outputs.go_paths != 'false' }}"

	// mqProofJobsEnv is the env key of the preflight step that computes the
	// merge queue proof: <gate check key>=<job name prefix>, one per line.
	mqProofJobsEnv = "MQ_PROOF_JOBS"

	// mqProofAllSuccess is the proof's per-key test: at least one job of the
	// key's name prefix, and every one of them `success`. A job a pull
	// request run skipped is `skipped`, so it never proves the key.
	mqProofAllSuccess = `select(.name | startswith($p))) | length > 0 and all(.conclusion == "success")`
)

// gateGoScopeCaseRe captures the job list of the gate's go_paths skip.
var gateGoScopeCaseRe = regexp.MustCompile(`case "\$name" in ([a-z|-]+)\) true ;; \*\) false ;; esac; then\n\s*echo "SKIP \$name \(the pull request changes only web/`)

// TestCIGoScopeCoversExactlyTheGoOnlyJobs holds the three places the scope is
// written to one another: the jobs whose `if:` carries goScopeClause, the
// gate's case list, and goScopedJobs; and the gate reads go_paths as GO_SEL.
func TestCIGoScopeCoversExactlyTheGoOnlyJobs(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	var withClause []string
	for _, j := range wf.Jobs {
		if strings.Contains(j.If, goScopeClause) {
			withClause = append(withClause, j.ID)
		}
	}
	var want []string
	for id := range goScopedJobs {
		want = append(want, id)
	}
	sort.Strings(want)
	sort.Strings(withClause)
	require.Equal(t, want, withClause, "the jobs whose if: carries %q", goScopeClause)

	step, _ := loadGateStep(t)
	require.Equal(t, goSelEnvValue, step.Env[goSelEnv], "the gate's %s", goSelEnv)
	m := gateGoScopeCaseRe.FindStringSubmatch(step.Run)
	require.NotNil(t, m, "the gate has no go_paths skip")
	gateJobs := strings.Split(m[1], "|")
	sort.Strings(gateJobs)
	require.Equal(t, want, gateJobs, "the jobs the gate's go_paths skip passes")
}

// TestCIGateScriptPassesAGoScopeSkipOnlyOnAPullRequest runs the gate's script
// over each Go-only job skipped: it passes only on a pull request that is not
// ci:full with go_paths exactly `false`. A merge_group run (no pull request
// flag) fails on the skip, so the queue never merges a tree whose Go jobs did
// not run; so does any other job's skip, and any failure.
func TestCIGateScriptPassesAGoScopeSkipOnlyOnAPullRequest(t *testing.T) {
	step, checks := loadGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)

	scoped := map[string]string{}
	var otherVar string
	for _, c := range checks {
		switch {
		case goScopedJobs[c.Job]:
			scoped[c.EnvVar] = "skipped"
		case (c.Tier == tierDocs || c.Tier == tierPR) && c.Job != scheduleGuardJobID && c.Job != toolchainJobID && otherVar == "":
			// A job every ready pull request runs, web-only ones included. The
			// toolchain job is not one: it skips when its image exists.
			otherVar = c.EnvVar
		}
	}
	require.Len(t, scoped, len(goScopedJobs), "the gate checks every Go-only job")
	require.NotEmpty(t, otherVar, "the gate checks a pr-tier or docs-tier job outside the scope")
	// A pull request that is not ci:full skips the full and nightly tiers.
	withSkips := func(over map[string]string) map[string]string {
		results := map[string]string{}
		for _, c := range checks {
			if c.Tier == tierFull || c.Tier == tierNightly {
				results[c.EnvVar] = "skipped"
			}
		}
		for k, v := range over {
			results[k] = v
		}
		return results
	}
	oneScopedFailed := map[string]string{}
	for k := range scoped {
		oneScopedFailed[k] = "skipped"
	}
	for k := range scoped {
		oneScopedFailed[k] = "failure"
		break
	}
	otherSkipped := map[string]string{}
	for k, v := range scoped {
		otherSkipped[k] = v
	}
	otherSkipped[otherVar] = "skipped"

	cases := []struct {
		name        string
		pullRequest string
		fullTier    string
		goSel       string
		results     map[string]string
		wantPass    bool
	}{
		{"skipped on a pull request that changes only web/", "true", "false", "false", withSkips(scoped), true},
		{"skipped on a pull request with Go inputs", "true", "false", "true", withSkips(scoped), false},
		{"skipped while GO_SEL did not render", "true", "false", "", withSkips(scoped), false},
		{"skipped on a ci:full pull request", "true", "true", "false", scoped, false},
		{"skipped on a merge_group run", "false", "true", "false", scoped, false},
		{"skipped on a run whose PULL_REQUEST did not render", "", "false", "false", withSkips(scoped), false},
		{"a job outside the scope skipped on a web/ pull request", "true", "false", "false", withSkips(otherSkipped), false},
		{"a Go-only job failed on a web/ pull request", "true", "false", "false", withSkips(oneScopedFailed), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=" + tc.fullTier,
				docsOnlyEnv + "=false",
				draftEnv + "=false",
				nightlyEnv + "=false",
				pullRequestEnv + "=" + tc.pullRequest,
				goSelEnv + "=" + tc.goSel,
			}
			runGateScript(t, bash, step, checks, env, tc.results, tc.wantPass)
		})
	}
}

// TestMQProofNeverTakesAScopeSkip is the build gate for the rule that a pull
// request run that skipped a job by scope never serves as the merge queue's
// proof for it (go-xkms #2851 holds the same rule for its scoped nested-module
// job). Here a scoped job skips whole, so the proof holds while its per-key
// test needs every job of the key's prefix `success`, and while each Go-only
// job's MQ_PROOF_JOBS prefix names that job, so its skipped run is the one
// the test reads.
func TestMQProofNeverTakesAScopeSkip(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	idx := slices.IndexFunc(wf.Jobs, func(j ciJob) bool { return j.ID == scheduleGuardJobID })
	require.GreaterOrEqual(t, idx, 0, "ci.yml has no %s job", scheduleGuardJobID)

	var proof ciStep
	for _, s := range wf.Jobs[idx].Steps {
		if _, ok := s.Env[mqProofJobsEnv]; ok {
			proof = s
		}
	}
	require.NotEmpty(t, proof.Run, "preflight has no step with %s", mqProofJobsEnv)
	require.Contains(t, proof.Run, mqProofAllSuccess,
		"the merge queue proof must take a key only when every job of its prefix succeeded: a scoped pull request run skips them")

	prefixes := map[string]string{}
	for _, line := range strings.Split(proof.Env[mqProofJobsEnv], "\n") {
		if key, prefix, ok := strings.Cut(line, "="); ok && key != "" {
			prefixes[key] = prefix
		}
	}
	jobs := mappingValue(wf.Doc, "jobs")
	for id := range goScopedJobs {
		prefix, listed := prefixes[id]
		if !listed {
			// Not provable at all: the queue always runs it.
			continue
		}
		name := mappingValue(mappingValue(jobs, id), "name")
		require.NotNil(t, name, "%s has no name", id)
		require.True(t, strings.HasPrefix(name.Value, prefix),
			"MQ_PROOF_JOBS %s=%q does not name job %s (%q): the proof would not see its skip", id, prefix, id, name.Value)
	}

	// #3857: every queue-tier job is skipped on an ordinary pull request. Its
	// prefix names it, so the proof reads the skip and the queue runs the job.
	_, checks := loadGateStep(t)
	for _, c := range checks {
		if c.Tier != tierQueue {
			continue
		}
		prefix, listed := prefixes[c.Job]
		if !listed {
			continue
		}
		require.NotEmpty(t, prefix, "%s: an empty prefix names every job", c.Job)
		name := mappingValue(mappingValue(jobs, c.Job), "name")
		require.NotNil(t, name, "%s has no name", c.Job)
		require.True(t, strings.HasPrefix(name.Value, prefix),
			"MQ_PROOF_JOBS %s=%q does not name job %s (%q): the proof would not see its skip", c.Job, prefix, c.Job, name.Value)
	}

	// The unit tests of the touched packages prove no job of the queue.
	require.NotContains(t, prefixes, unitJobID)
	unit := mappingValue(mappingValue(jobs, unitJobID), "name")
	require.NotNil(t, unit, "%s has no name", unitJobID)
	for key, prefix := range prefixes {
		require.False(t, strings.HasPrefix(unit.Value, prefix), "the proof of %s would read the %s job", key, unitJobID)
	}
}
