package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #3133: four merge queue runs on 2026-12-09 lost a leg to "no integration
// image": each leg pulled the multi-GB image in its own path, under a 900 s
// timeout, while the host's disk was loaded. The integration-distribute job
// now pulls it onto the pool daemons before the legs start, under the
// digest's pull lock, and a leg leases it. Actions does not place a slot on
// every daemon, so a leg whose daemon no slot reached pulls the image once
// itself, under the same lock, and only then.
const (
	reasonLegsBeforeDistribution = "the integration legs do not need integration-distribute, or it does not need integration-image: a leg may start before the image is on its daemon"
	reasonPullWithoutDigestLock  = "a step pulls the integration image without first holding its per-digest pull lock (go-trusted-platform-ci-pull-<digest>)"
	reasonLegStepPulls           = "an integration leg pulls the image, or waits on its pull lock, before finding the distributed reference missing on its daemon"
	reasonTimeoutNotClassified   = "the distribution pull has no exit 124 branch of its own naming the extracting layer and the elapsed time"
	reasonDistMaySkipLegs        = "integration-distribute is not continue-on-error: a failed or timed-out slot skips every leg, though a leg pulls the image itself where distribution did not reach"
	reasonDistTimeoutShort       = "integration-distribute's timeout-minutes is below the worst case of its lock waits and pulls: a slot can be killed holding a lock"
	reasonDistRunsOffPool        = "integration-distribute runs more than one slot off github.com, or a step of it runs off the pool, where each job's VM is thrown away"

	ciDigestPullLock = `image_lock "go-trusted-platform-ci-pull-`
	ciITPull         = `docker pull "$IT_IMAGE_REF"`
	ciPullTimeoutIf  = `if [ "$rc" -eq 124 ]; then`
	// ciLegRefMissing opens the leg's branch for a daemon no distribution
	// slot reached; the leg's pull lock and pull sit inside it.
	ciLegRefMissing = `if ! docker image inspect "$IT_IMAGE_REF" >/dev/null 2>&1; then`
	ciDistPoolOnly  = "github.server_url == 'https://github.com' && runner.environment != 'github-hosted'"
	ciDistOneSlot   = "fromJSON('[1]')"
)

// jobNeeds returns the ids job's needs: names.
func jobNeeds(t *testing.T, wf ciWorkflow, id string) []string {
	t.Helper()
	job, _ := ciRawJob(t, wf, id)
	needs := mappingValue(job, "needs")
	if needs == nil {
		return nil
	}
	if needs.Value != "" {
		return []string{needs.Value}
	}
	var out []string
	for _, n := range needs.Content {
		out = append(out, n.Value)
	}
	return out
}

// itDistributeFindings returns the reasons wf breaks the #3133 shape.
func itDistributeFindings(t *testing.T, wf ciWorkflow) []string {
	t.Helper()
	var found []string
	if !slices.Contains(jobNeeds(t, wf, ciLegJob), ciDistJob) || !slices.Contains(jobNeeds(t, wf, ciDistJob), ciImageJob) {
		found = append(found, reasonLegsBeforeDistribution)
	}
	for _, id := range []string{ciImageJob, ciDistJob, ciLegJob} {
		_, steps := ciRawJob(t, wf, id)
		for _, step := range steps {
			if id == ciLegJob && (strings.Contains(step.Run, "docker pull") || strings.Contains(step.Run, ciDigestPullLock)) {
				miss := strings.Index(step.Run, ciLegRefMissing)
				lock, pulls := strings.Index(step.Run, ciDigestPullLock), strings.Index(step.Run, "docker pull")
				if miss < 0 || (lock >= 0 && lock < miss) || (pulls >= 0 && pulls < miss) {
					found = append(found, reasonLegStepPulls)
				}
			}
			pull := strings.Index(step.Run, ciITPull)
			if pull < 0 {
				continue
			}
			if lock := strings.Index(step.Run, ciDigestPullLock); lock < 0 || lock > pull {
				found = append(found, reasonPullWithoutDigestLock)
			}
		}
	}
	pull := ""
	_, steps := ciRawJob(t, wf, ciDistJob)
	for _, step := range steps {
		if step.ID == "pull" {
			pull = step.Run
		}
	}
	branch := ""
	if i := strings.Index(pull, ciPullTimeoutIf); i >= 0 {
		branch = pull[i:]
		if end := strings.Index(branch, " fi\n"); end >= 0 {
			branch = branch[:end]
		}
	}
	for _, want := range []string{"timed out (exit 124)", `$(pull_stalled_layer "$pull_log")`, "$(($(date +%s) - started)) s"} {
		if !strings.Contains(branch, want) {
			found = append(found, reasonTimeoutNotClassified)
			break
		}
	}
	distJob, _ := ciRawJob(t, wf, ciDistJob)
	if v := mappingValue(distJob, "continue-on-error"); v == nil || v.Value != "true" {
		found = append(found, reasonDistMaySkipLegs)
	}
	if v := mappingValue(distJob, "timeout-minutes"); v == nil || atoi(t, v.Value)*60 < distWorstCase(t, wf) {
		found = append(found, reasonDistTimeoutShort)
	}
	offPool := false
	if strategy := mappingValue(distJob, "strategy"); strategy == nil || mappingValue(mappingValue(strategy, "matrix"), "slot") == nil ||
		!strings.Contains(mappingValue(mappingValue(strategy, "matrix"), "slot").Value, ciDistOneSlot) {
		offPool = true
	}
	for _, step := range steps {
		if !strings.Contains(step.If, ciDistPoolOnly) && !strings.Contains(step.If, "steps.lease.outcome == 'success'") {
			offPool = true
		}
	}
	if offPool {
		found = append(found, reasonDistRunsOffPool)
	}
	return found
}

var (
	ciLockWait   = regexp.MustCompile(`image_lock "?[^ "]+"? (\d+)(?: (\d+))?`)
	ciPullBound  = regexp.MustCompile(`timeout (\d+) docker pull`)
	ciPullDelays = regexp.MustCompile(`for delay in ([^;]*); do`)
	ciPullRounds = regexp.MustCompile(`"\$tries" -lt (\d+)`)
)

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(s))
	require.NoError(t, err, "not a number: %q", s)
	return n
}

// lockWaits sums the longest wait of every image_lock call in run: its third
// argument, or its stale age plus 60 s.
func lockWaits(t *testing.T, run string) int {
	sum := 0
	for _, m := range ciLockWait.FindAllStringSubmatch(run, -1) {
		if m[2] != "" {
			sum += atoi(t, m[2])
		} else {
			sum += atoi(t, m[1]) + 60
		}
	}
	return sum
}

// distWorstCase returns, in seconds, the longest the distribution job's
// lease and pull steps can wait and pull: the lease step's lock waits, then
// each round of the pull step's lock waits, pull tries and retry sleeps.
func distWorstCase(t *testing.T, wf ciWorkflow) int {
	t.Helper()
	total := 0
	_, steps := ciRawJob(t, wf, ciDistJob)
	for _, step := range steps {
		switch step.ID {
		case "lease":
			total += lockWaits(t, step.Run)
		case "pull":
			rounds := 1
			if m := ciPullRounds.FindStringSubmatch(step.Run); m != nil {
				rounds = atoi(t, m[1])
			}
			pull := 0
			if m := ciPullBound.FindStringSubmatch(step.Run); m != nil {
				pull = atoi(t, m[1])
			}
			tries, sleeps := 1, 0
			if m := ciPullDelays.FindStringSubmatch(step.Run); m != nil {
				tries = len(strings.Fields(m[1]))
				for _, d := range strings.Fields(m[1]) {
					if n, err := strconv.Atoi(d); err == nil {
						sleeps += n
					}
				}
			}
			total += rounds * (lockWaits(t, step.Run) + tries*pull + sleeps)
		}
	}
	return total
}

// TestCIIntegrationImageIsDistributedBeforeTheLegs pins the #3133 shape: the
// distribution job precedes the legs and never skips them, its timeout
// covers its waits, it runs one no-op slot off the pool, a leg pulls or
// waits on the pull lock only where the distributed image is missing, every
// pull of the image holds the per-digest lock first, and exit 124 has its
// own message.
func TestCIIntegrationImageIsDistributedBeforeTheLegs(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	workflow := string(data)
	wf, err := parseCIWorkflow(ciWorkflowFile, data)
	require.NoError(t, err)
	require.Empty(t, itDistributeFindings(t, wf))

	cases := []struct {
		name, job, old, new, reason string
	}{
		{
			name:   "the legs do not need the distribution",
			job:    ciLegJob,
			old:    "needs: [integration-distribute, integration-image, preflight]",
			new:    "needs: [integration-image, preflight]",
			reason: reasonLegsBeforeDistribution,
		},
		{
			name:   "a leg pulls even where the distributed image is",
			job:    ciLegJob,
			old:    ciLegRefMissing,
			new:    "if true; then",
			reason: reasonLegStepPulls,
		},
		{
			name:   "a leg pulls without the digest lock",
			job:    ciLegJob,
			old:    ciDigestPullLock + "${digest:0:12}\" 3600 || exit 1\n",
			new:    "true\n",
			reason: reasonPullWithoutDigestLock,
		},
		{
			name:   "the distribution pulls without the digest lock",
			job:    ciDistJob,
			old:    ciDigestPullLock + "${digest:0:12}\" 3600 900",
			new:    "true",
			reason: reasonPullWithoutDigestLock,
		},
		{
			name:   "a failed slot skips the legs",
			job:    ciDistJob,
			old:    "    continue-on-error: true\n",
			new:    "",
			reason: reasonDistMaySkipLegs,
		},
		{
			name:   "the job timeout is below its waits",
			job:    ciDistJob,
			old:    "    timeout-minutes: 180\n",
			new:    "    timeout-minutes: 60\n",
			reason: reasonDistTimeoutShort,
		},
		{
			name:   "the distribution waits out the whole pull lock",
			job:    ciDistJob,
			old:    "${digest:0:12}\" 3600 900",
			new:    "${digest:0:12}\" 3600",
			reason: reasonDistTimeoutShort,
		},
		{
			name:   "seven slots off github.com",
			job:    ciDistJob,
			old:    ciDistOneSlot,
			new:    "fromJSON('[1, 2, 3, 4, 5, 6, 7]')",
			reason: reasonDistRunsOffPool,
		},
		{
			name:   "the checkout runs off the pool",
			job:    ciDistJob,
			old:    " # v6\n        if: " + ciDistPoolOnly + "\n",
			new:    " # v6\n",
			reason: reasonDistRunsOffPool,
		},
		{
			name:   "exit 124 falls into the generic failure",
			job:    ciDistJob,
			old:    ciPullTimeoutIf,
			new:    "if false; then",
			reason: reasonTimeoutNotClassified,
		},
		{
			name:   "the timeout names no layer",
			job:    ciDistJob,
			old:    ` while extracting layer $(pull_stalled_layer "$pull_log")`,
			new:    "",
			reason: reasonTimeoutNotClassified,
		},
		{
			name:   "the timeout names no elapsed time",
			job:    ciDistJob,
			old:    ` after $(($(date +%s) - started)) s`,
			new:    "",
			reason: reasonTimeoutNotClassified,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, end := ciJobSpan(t, workflow, tc.job)
			scope := workflow[start:end]
			require.Equal(t, 1, strings.Count(scope, tc.old), "job %s no longer carries %q", tc.job, tc.old)
			mutated := workflow[:start] + strings.Replace(scope, tc.old, tc.new, 1) + workflow[end:]
			wf, err := parseCIWorkflow(ciWorkflowFile, []byte(mutated))
			require.NoError(t, err)
			require.Equal(t, []string{tc.reason}, itDistributeFindings(t, wf))
		})
	}
}

// TestCIDistributionPullTimeoutNamesTheLayer runs the distribution step with a
// pull that times out while extracting a layer: it says exit 124, the layer
// and the elapsed time, does not retry, leases nothing, and the leg's lease
// step on that daemon names the distribution that did not finish.
func TestCIDistributionPullTimeoutNamesTheLayer(t *testing.T) {
	t.Parallel()
	setup := func(home string) {
		fake := "#!/usr/bin/env bash\nprintf '%s\\n' 'aaaa: Pulling fs layer' 'bbbb: Pulling fs layer' 'aaaa: Pull complete'\nexit 124\n"
		require.NoError(t, writeExecutable(filepath.Join(filepath.Dir(home), "bin", "timeout"), []byte(fake), 0o755))
	}
	r := runRegistrySteps(t, setup, []string{"GITHUB_RUN_ID=7", "GITHUB_RUN_ATTEMPT=1"},
		ciStepRun(t, ciDistJob, "pull"), ciStepRun(t, ciLegJob, "pull"))
	require.NoError(t, r.err, r.log)
	require.Regexp(t, `timed out \(exit 124\) after \d+ s while extracting layer bbbb; this daemon's distribution did not finish`, r.log)
	require.Empty(t, r.read("sleeps"), "a timed-out pull was retried:\n%s", r.log)
	require.NotContains(t, r.output, "leased=true", r.log)
	require.Contains(t, r.output, "missing=the distribution to daemon unknown did not finish", r.log)
}

// recordingLock is image-lock.sh that takes every lock at once and records
// its name, so a test sees which locks a step waited on.
const recordingLock = `image_lock() { echo "${1:-}" >> "$FAKE_DOCKER_STATE/lock-names"; return 0; }
image_unlock() { :; }
`

func useRecordingLock(t *testing.T) func(home string) {
	return func(home string) {
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(home), "runner-temp", "image-lock.sh"), []byte(recordingLock), 0o644))
	}
}

// TestCILegPullsWhereDistributionNeverReached holds the review's P1 on #3145:
// Actions may place no distribution slot on the daemon a leg lands on. That
// leg pulls the pushed reference itself, under the digest's pull lock, and
// leases it; a leg whose daemon holds the distributed reference neither
// pulls nor waits on the pull lock.
func TestCILegPullsWhereDistributionNeverReached(t *testing.T) {
	t.Parallel()
	leg := ciStepRun(t, ciLegJob, "pull")
	push := ciStepRun(t, ciImageJob, "push")

	t.Run("no slot reached the daemon", func(t *testing.T) {
		forget := `docker rmi "$(cat "$FAKE_DOCKER_STATE/pushed")"`
		r := runRegistrySteps(t, useRecordingLock(t), []string{"GITHUB_RUN_ID=7", "GITHUB_RUN_ATTEMPT=1"}, push, forget, leg)
		require.NoError(t, r.err, r.log)
		require.NotEmpty(t, r.read("pushed"), r.log)
		require.Equal(t, r.read("pushed"), r.read("pulled"), "the leg's pull reference:\n%s", r.log)
		require.Contains(t, r.log, "no integration-distribute job of run 7 attempt 1 left the image there; the leg pulls it once under the digest's pull lock", r.log)
		require.Contains(t, r.read("lock-names"), "go-trusted-platform-ci-pull-", r.log)
		require.Contains(t, r.output, "leased=true", r.log)
		require.NotContains(t, r.output, "missing=", r.log)
	})
	t.Run("the distributed image is there", func(t *testing.T) {
		r := runRegistrySteps(t, useRecordingLock(t), []string{"GITHUB_RUN_ID=7", "GITHUB_RUN_ATTEMPT=1"}, push, leg)
		require.NoError(t, r.err, r.log)
		require.Empty(t, r.read("pulled"), "the leg pulled an image its daemon holds:\n%s", r.log)
		require.NotContains(t, r.read("lock-names"), "go-trusted-platform-ci-pull-", "the leg waited on the pull lock with the image on its daemon:\n%s", r.log)
		require.Contains(t, r.output, "leased=true", r.log)
	})
}
