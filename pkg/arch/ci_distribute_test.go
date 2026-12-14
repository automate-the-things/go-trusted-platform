package arch

// #3133: the integration image reaches every pool daemon once per digest
// before any integration leg starts. On 2026-12-09 four merge-queue legs
// pulled and extracted the multi-GB image inside their own critical path,
// the host's disk load pushed the extraction past the pull's 900 s cap, and
// the legs ended "no integration image" with the cause (a stalled
// extraction, which layer, how long) lost. These tests pin the fix's shape
// in ci.yml and run its steps against a fake docker.

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	// ciDistributeJob distributes the image job's image to each pool daemon.
	ciDistributeJob = "integration-distribute"
	// ciDistributeStep is its step that pulls on one daemon.
	ciDistributeStep = "distribute"
	// ciPullLockCall takes the digest's pull lock, the one lock under which
	// any job of the image's path may run `docker pull`.
	ciPullLockCall = `image_lock "go-trusted-platform-ci-pull-${digest:0:12}" `
	// ciLegDistributedGuard is the leg pull step's refusal to pull once the
	// image was distributed.
	ciLegDistributedGuard = `elif [ "$IT_DISTRIBUTED" = true ]; then`
	// ciPullTimeoutCase classifies a pull timeout(1) killed.
	ciPullTimeoutCase = `if [ "$rc" -eq 124 ]; then`
	// ciPullTimeoutMessage opens the timeout's own message.
	ciPullTimeoutMessage = `::error::timeout (exit 124): the pull of `
	// ciDistributedCondition is the condition under which the distribute
	// job's matrix names the pool daemons and the leg pull step reads
	// IT_DISTRIBUTED as true; the two must agree.
	ciDistributedCondition = `needs.integration-image.outputs.image_tag != '' && startsWith(needs.preflight.outputs.runner_docker, '[') && vars.CI_POOL_DOCKER_LABELS`
)

// distributionFindings lists every way ci.yml departs from #3133's shape:
// the distribution precedes the legs, no step of the image's path runs
// `docker pull` outside the digest's pull lock, a distributed leg never
// pulls, and a pull timeout has its own message.
func distributionFindings(t *testing.T, wf ciWorkflow) []string {
	t.Helper()
	var findings []string
	var dist, legs *ciJob
	for i := range wf.Jobs {
		switch wf.Jobs[i].ID {
		case ciDistributeJob:
			dist = &wf.Jobs[i]
		case ciLegJob:
			legs = &wf.Jobs[i]
		}
	}
	if dist == nil || legs == nil {
		return append(findings, "ci.yml lacks the "+ciDistributeJob+" or the "+ciLegJob+" job")
	}
	if !slices.Contains(dist.Needs, ciImageJob) {
		findings = append(findings, ciDistributeJob+" does not need "+ciImageJob+": it distributes an image not yet built")
	}
	if !slices.Contains(legs.Needs, ciDistributeJob) {
		findings = append(findings, ciLegJob+" does not need "+ciDistributeJob+": a leg can start before the image is on its daemon")
	}
	matrix := mappingValue(mappingValue(mappingValue(mappingValue(mappingValue(wf.Doc, "jobs"), ciDistributeJob), "strategy"), "matrix"), "daemon")
	if matrix == nil || !strings.Contains(matrix.Value, ciDistributedCondition+" || '[\"\"]'") {
		findings = append(findings, ciDistributeJob+"'s matrix does not take one daemon per CI_POOL_DOCKER_LABELS entry under "+ciDistributedCondition)
	}

	_, distSteps := ciRawJob(t, wf, ciDistributeJob)
	_, legSteps := ciRawJob(t, wf, ciLegJob)
	distPulls := false
	for _, job := range []struct {
		id    string
		steps []ciRawStep
	}{{ciDistributeJob, distSteps}, {ciLegJob, legSteps}} {
		for _, step := range job.steps {
			pull := strings.Index(step.Run, "docker pull")
			if pull < 0 {
				continue
			}
			where := job.id + " / " + step.Name
			if job.id == ciDistributeJob && step.ID == ciDistributeStep {
				distPulls = true
			}
			if lock := strings.Index(step.Run, ciPullLockCall); lock < 0 || lock > pull {
				findings = append(findings, where+" runs docker pull without the digest's pull lock")
			}
			if !strings.Contains(step.Run, ciPullTimeoutCase) || !strings.Contains(step.Run, ciPullTimeoutMessage) {
				findings = append(findings, where+" gives a pull timeout (exit 124) no message of its own")
			}
			if job.id != ciLegJob {
				continue
			}
			if guard := strings.Index(step.Run, ciLegDistributedGuard); guard < 0 || guard > pull {
				findings = append(findings, where+" pulls on a daemon the image was distributed to: the leg only leases")
			} else if rest := step.Run[guard:pull]; !strings.Contains(rest, "::error::daemon $daemon holds no ") || !strings.Contains(rest, "exit 1") {
				findings = append(findings, where+" does not fail naming the daemon whose distribution did not finish")
			}
			if step.Env["IT_DISTRIBUTED"] != "${{ "+ciDistributedCondition+" != '' }}" {
				findings = append(findings, where+"'s IT_DISTRIBUTED is not the distribute job's condition")
			}
		}
	}
	if !distPulls {
		findings = append(findings, ciDistributeJob+" has no step "+ciDistributeStep+" that pulls the image")
	}
	return findings
}

// TestCIIntegrationImageIsDistributedBeforeTheLegs pins #3133's shape on
// the real ci.yml.
func TestCIIntegrationImageIsDistributedBeforeTheLegs(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	require.Empty(t, distributionFindings(t, wf))
}

// TestCIIntegrationImageDistributionFindings shows each regression of the
// shape is caught.
func TestCIIntegrationImageDistributionFindings(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	workflow := string(data)
	for _, tc := range []struct {
		name, old, new, want string
	}{
		{"legs start before the distribution", "needs: [integration-image, integration-distribute, preflight]", "needs: [integration-image, preflight]", "a leg can start before the image is on its daemon"},
		{"the leg pulls on a distributed daemon", "            " + ciLegDistributedGuard + "\n", "            elif false; then\n", "the leg only leases"},
		{"the leg pull takes no pull lock", "            image_lock \"go-trusted-platform-ci-pull-${digest:0:12}\" 3600 || exit 1\n            if docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n              echo \"$IT_IMAGE_REF is already on this runner's daemon", "            if docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n              echo \"$IT_IMAGE_REF is already on this runner's daemon", "integration / Pull the integration image from the LAN registry runs docker pull without the digest's pull lock"},
		{"the distribution takes no pull lock", "          image_lock \"go-trusted-platform-ci-pull-${digest:0:12}\" 3600 || exit 1\n          if docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n            echo \"$IT_IMAGE_REF is already on daemon", "          if docker image inspect \"$IT_IMAGE_REF\" >/dev/null 2>&1; then\n            echo \"$IT_IMAGE_REF is already on daemon", "integration-distribute / Distribute the integration image to this daemon runs docker pull without the digest's pull lock"},
		{"the leg's timeout has no message", "                if [ \"$rc\" -eq 124 ]; then\n                  pull_timed_out \"$pull_log\" 900", "                if false; then\n                  pull_timed_out \"$pull_log\" 900", "integration / Pull the integration image from the LAN registry gives a pull timeout (exit 124) no message of its own"},
		{"the distribution's timeout has no message", "              if [ \"$rc\" -eq 124 ]; then\n                pull_timed_out \"$pull_log\" 1800", "              if false; then\n                pull_timed_out \"$pull_log\" 1800", "integration-distribute / Distribute the integration image to this daemon gives a pull timeout (exit 124) no message of its own"},
		{"IT_DISTRIBUTED disagrees with the matrix", "IT_DISTRIBUTED: ${{ needs.integration-image.outputs.image_tag != '' && ", "IT_DISTRIBUTED: ${{ ", "IT_DISTRIBUTED is not the distribute job's condition"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, 1, strings.Count(workflow, tc.old), "the workflow no longer carries %q", tc.old)
			wf, err := parseCIWorkflow(ciWorkflowFile, []byte(strings.Replace(workflow, tc.old, tc.new, 1)))
			require.NoError(t, err)
			findings := distributionFindings(t, wf)
			require.Len(t, findings, 1, "%q", findings)
			require.Contains(t, findings[0], tc.want)
		})
	}
}

// fixtureRefOnDaemon puts the LAN registry reference on the fake daemon, as
// the distribute job leaves it.
func fixtureRefOnDaemon(home string) {
	tags := filepath.Join(filepath.Dir(home), "state", "tags")
	enc := strings.NewReplacer("/", "_", ":", "_", "@", "_").Replace(ciFixtureImageRef)
	if err := os.WriteFile(filepath.Join(tags, enc), []byte("sha256:1111\n"), 0o644); err != nil {
		panic(err)
	}
}

// TestCIDistributedLegOnlyLeases runs the leg pull step once the image was
// distributed: it leases the distributed image and never pulls, and a
// daemon the distribution missed fails the leg naming that daemon.
func TestCIDistributedLegOnlyLeases(t *testing.T) {
	pull := ciStepRun(t, ciLegJob, "pull")
	t.Run("distributed", func(t *testing.T) {
		r := runRegistrySteps(t, fixtureRefOnDaemon, []string{"IT_DISTRIBUTED=true"}, pull)
		require.NoError(t, r.err, r.log)
		require.Empty(t, r.read("pulled"), "a distributed leg pulled:\n%s", r.log)
		require.Contains(t, r.output, "leased=true", r.log)
	})
	t.Run("distribution missed this daemon", func(t *testing.T) {
		r := runRegistrySteps(t, nil, []string{"IT_DISTRIBUTED=true", "FAKE_DAEMON_NAME=pool-host-2"}, pull)
		require.Error(t, r.err, r.log)
		require.Empty(t, r.read("pulled"), "a distributed leg pulled:\n%s", r.log)
		require.NotContains(t, r.output, "leased=true", r.log)
		require.Contains(t, r.log, "::error::daemon pool-host-2 holds no "+ciFixtureImageRef+": its distribution did not finish", r.log)
	})
}

// pullTimeoutOutput is a pull's progress when timeout(1) killed it: both
// layers downloaded, the first extracted, the second still extracting.
const pullTimeoutOutput = `aaaaaaaaaaaa: Pulling fs layer\nbbbbbbbbbbbb: Pulling fs layer\naaaaaaaaaaaa: Download complete\nbbbbbbbbbbbb: Download complete\naaaaaaaaaaaa: Pull complete`

var pullTimeoutRe = regexp.MustCompile(`::error::timeout \(exit 124\): the pull of ` + regexp.QuoteMeta(ciFixtureImageRef) + ` on daemon daemon-a hit its (900|1800) s cap after [0-9]+ s; layer bbbbbbbbbbbb was extracting, 1 of 2 layers complete`)

// TestCIPullTimeoutHasItsOwnMessage runs both pulls into a timeout: each
// names the layer that was extracting and the elapsed time, and neither
// retries it as a transient error.
func TestCIPullTimeoutHasItsOwnMessage(t *testing.T) {
	env := []string{"FAKE_PULL_RC=124", "FAKE_PULL_OUTPUT=" + pullTimeoutOutput, "IT_DAEMON_LABEL=pool-a"}
	t.Run("leg fallback", func(t *testing.T) {
		r := runRegistrySteps(t, nil, env, ciStepRun(t, ciLegJob, "pull"))
		require.NoError(t, r.err, r.log)
		require.Regexp(t, pullTimeoutRe, r.log)
		require.Equal(t, 1, strings.Count(r.read("pulled")+"\n", "\n"), "pull attempts:\n%s", r.log)
		require.NotContains(t, r.output, "leased=true", r.log)
	})
	t.Run("distribution", func(t *testing.T) {
		r := runRegistrySteps(t, nil, env, ciStepRun(t, ciDistributeJob, ciDistributeStep))
		require.Error(t, r.err, r.log)
		require.Regexp(t, pullTimeoutRe, r.log)
		require.Equal(t, 1, strings.Count(r.read("pulled")+"\n", "\n"), "pull attempts:\n%s", r.log)
	})
}

// TestCIDistributionPullsOncePerDaemon runs the distribute step: it pulls
// the image job's reference once, checks its layers, and a daemon already
// holding it is not pulled again.
func TestCIDistributionPullsOncePerDaemon(t *testing.T) {
	step := ciStepRun(t, ciDistributeJob, ciDistributeStep)
	env := []string{"IT_DAEMON_LABEL=pool-a"}
	t.Run("pulls", func(t *testing.T) {
		r := runRegistrySteps(t, nil, env, step)
		require.NoError(t, r.err, r.log)
		require.Equal(t, ciFixtureImageRef, r.read("pulled"), r.log)
		require.Contains(t, r.log, "daemon daemon-a (runner label pool-a) holds "+ciFixtureImageRef+" with the image job's layers", r.log)
		leases, err := os.ReadDir(filepath.Join(r.state, "containers"))
		require.NoError(t, err)
		require.Empty(t, leases, "the distribution left a lock or container behind")
	})
	t.Run("already on the daemon", func(t *testing.T) {
		r := runRegistrySteps(t, fixtureRefOnDaemon, env, step)
		require.NoError(t, r.err, r.log)
		require.Empty(t, r.read("pulled"), r.log)
	})
	t.Run("other layers", func(t *testing.T) {
		r := runRegistrySteps(t, nil, append(env, "FAKE_PULLED_ID=sha256:9999", `FAKE_PULLED_LAYERS=["sha256:cccc"]`), step)
		require.Error(t, r.err, r.log)
		require.Contains(t, r.log, "::error::the LAN registry gave daemon daemon-a "+ciFixtureImageRef+" as layers ", r.log)
	})
	t.Run("pull fails", func(t *testing.T) {
		r := runRegistrySteps(t, nil, append(env, "FAKE_PULL_FAILS=1"), step)
		require.Error(t, r.err, r.log)
		require.Contains(t, r.log, "::error::pulling "+ciFixtureImageRef+" to daemon daemon-a (runner label pool-a) failed (exit 1)", r.log)
	})
}
