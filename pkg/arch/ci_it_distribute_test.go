package arch

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #3133: four merge queue runs on 2026-12-09 lost a leg to "no integration
// image": each leg pulled the multi-GB image in its own path, under a 900 s
// timeout, while the host's disk was loaded. The integration-distribute job
// now pulls it onto each daemon before the legs start, under the digest's
// pull lock, and a leg only leases.
const (
	reasonLegsBeforeDistribution = "the integration legs do not need integration-distribute, or it does not need integration-image: a leg may start before the image is on its daemon"
	reasonPullWithoutDigestLock  = "a step pulls the integration image without first holding its per-digest pull lock (go-trusted-platform-ci-pull-<digest>)"
	reasonLegStepPulls           = "an integration leg step runs docker pull; only integration-distribute pulls"
	reasonTimeoutNotClassified   = "the distribution pull has no exit 124 branch of its own naming the extracting layer and the elapsed time"

	ciDigestPullLock = `image_lock "go-trusted-platform-ci-pull-`
	ciITPull         = `docker pull "$IT_IMAGE_REF"`
	ciPullTimeoutIf  = `if [ "$rc" -eq 124 ]; then`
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
			if id == ciLegJob && strings.Contains(step.Run, "docker pull") {
				found = append(found, reasonLegStepPulls)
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
	return found
}

// TestCIIntegrationImageIsDistributedBeforeTheLegs pins the #3133 shape: the
// distribution job precedes the legs, no leg step pulls, every pull of the
// image holds the per-digest lock first, and exit 124 has its own message.
func TestCIIntegrationImageIsDistributedBeforeTheLegs(t *testing.T) {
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
			name:   "a leg pulls the image itself",
			job:    ciLegJob,
			old:    "          if ! docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n",
			new:    "          timeout 900 docker pull \"$IT_IMAGE_REF\" || true\n          if ! docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n",
			reason: reasonLegStepPulls,
		},
		{
			name:   "the distribution pulls without the digest lock",
			job:    ciDistJob,
			old:    ciDigestPullLock + "${digest:0:12}\" 3600 || exit 1\n",
			new:    "true\n",
			reason: reasonPullWithoutDigestLock,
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
	setup := func(home string) {
		fake := "#!/usr/bin/env bash\nprintf '%s\\n' 'aaaa: Pulling fs layer' 'bbbb: Pulling fs layer' 'aaaa: Pull complete'\nexit 124\n"
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(home), "bin", "timeout"), []byte(fake), 0o755))
	}
	r := runRegistrySteps(t, setup, []string{"GITHUB_RUN_ID=7", "GITHUB_RUN_ATTEMPT=1"},
		ciStepRun(t, ciDistJob, "pull"), ciStepRun(t, ciLegJob, "pull"))
	require.NoError(t, r.err, r.log)
	require.Regexp(t, `timed out \(exit 124\) after \d+ s while extracting layer bbbb; this daemon's distribution did not finish`, r.log)
	require.Empty(t, r.read("sleeps"), "a timed-out pull was retried:\n%s", r.log)
	require.NotContains(t, r.output, "leased=true", r.log)
	require.Contains(t, r.output, "missing=the distribution to daemon unknown did not finish", r.log)
}
