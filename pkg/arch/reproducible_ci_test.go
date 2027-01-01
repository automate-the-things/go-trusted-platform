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
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// reproducible-builds (#3451): ci.yml builds the release assets of a commit
// in two jobs on every merge and compares them byte by byte; release.yml
// builds them again on two machines and publishes only what compared equal.
const (
	reproBuildJob   = "reproducible-build"
	reproCompareJob = "reproducible-compare"
	reproCompare    = "scripts/repro-compare.sh"
	reproBundle     = "scripts/repro-leg.sh npm-bundle"

	// reproStrings reads both legs' own strings, and refuses fewer.
	reproStringsA     = "reproducible-a/strings"
	reproStringsB     = "reproducible-b/strings"
	reproStringsCount = `[ "${#strings[@]}" -eq 16 ]`
	reproCompareLine  = `scripts/repro-compare.sh "${strings[@]}" `
)

// reproLegRun matches a step that runs one leg in the toolchain image: the
// leg, then scripts/release-assets.sh build.
var reproLegRun = regexp.MustCompile(`scripts/in-toolchain-image\.sh "\$TOOLCHAIN_IMAGE" \\?\s*` +
	`scripts/repro-leg\.sh run (\S+) /repro-npm\.tar scripts/release-assets\.sh build "\$VERSION" >`)

type reproStep struct {
	Name            string            `yaml:"name"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	With            map[string]string `yaml:"with"`
	Env             map[string]string `yaml:"env"`
	Run             string            `yaml:"run"`
	ContinueOnError string            `yaml:"continue-on-error"`
}

type reproJob struct {
	If              string            `yaml:"if"`
	Needs           yaml.Node         `yaml:"needs"`
	Permissions     map[string]string `yaml:"permissions"`
	ContinueOnError string            `yaml:"continue-on-error"`
	Strategy        struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []reproStep `yaml:"steps"`
}

func (j reproJob) needs(id string) bool {
	if j.Needs.Value == id {
		return true
	}
	for _, n := range j.Needs.Content {
		if n.Value == id {
			return true
		}
	}
	return false
}

// step is the index of the first step whose run holds s, or -1.
func (j reproJob) step(s string) int {
	for i, st := range j.Steps {
		if strings.Contains(st.Run, s) {
			return i
		}
	}
	return -1
}

func loadReproJobs(t *testing.T, file string) map[string]reproJob {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), file))
	require.NoError(t, err)
	var wf struct {
		Jobs map[string]reproJob `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf.Jobs
}

// requireReproLeg checks the step that builds leg: in the toolchain image,
// with the npm bundle made before it, under the leg's own uid.
func requireReproLeg(t *testing.T, job reproJob, leg, uid string) int {
	t.Helper()
	i := job.step("scripts/repro-leg.sh run")
	require.GreaterOrEqual(t, i, 0, "a step runs the leg")
	m := reproLegRun.FindStringSubmatch(job.Steps[i].Run)
	require.NotNil(t, m, "the leg runs scripts/release-assets.sh build through scripts/in-toolchain-image.sh:\n%s", job.Steps[i].Run)
	require.Equal(t, leg, m[1])
	require.Equal(t, uid, job.Steps[i].Env["IN_IMAGE_UID"], "the legs run as different users")
	require.Contains(t, job.Steps[i].Env["IN_IMAGE_COPY"], ":/repro-npm.tar")
	require.Empty(t, job.Steps[i].Env["IN_IMAGE_NETWORK"], "a leg has no network")
	bundle := job.step(reproBundle)
	require.GreaterOrEqual(t, bundle, 0)
	require.Greater(t, i, bundle)
	exact := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	for _, st := range job.Steps {
		if strings.HasPrefix(st.Uses, "actions/setup-node@") {
			require.Regexp(t, exact, st.With["node-version"], "both legs pack the SDK with one exact Node.js")
			return i
		}
	}
	t.Fatal("no setup-node step")
	return i
}

func requireReproCompare(t *testing.T, job reproJob) int {
	t.Helper()
	i := job.step(reproCompareLine)
	require.GreaterOrEqual(t, i, 0, "a step runs %s with the legs' strings", reproCompare)
	run := job.Steps[i].Run
	require.Contains(t, run, reproStringsA)
	require.Contains(t, run, reproStringsB)
	require.Contains(t, run, "reproducible-a/assets")
	require.Contains(t, run, "reproducible-b/assets")
	count := strings.Index(run, reproStringsCount)
	require.GreaterOrEqual(t, count, 0, "a leg without its strings fails the comparison")
	require.Less(t, count, strings.Index(run, reproCompareLine))
	require.Empty(t, job.Steps[i].ContinueOnError)
	require.Empty(t, job.Steps[i].If)
	require.Empty(t, job.ContinueOnError)
	return i
}

// requireReproResults checks the comparison's first step: !cancelled() in the
// job's if: lifts the implied success check, so the step itself fails the job
// unless preflight and both legs succeeded. It runs the step's script.
func requireReproResults(t *testing.T, job reproJob, comparison int) {
	t.Helper()
	st := job.Steps[0]
	require.Less(t, 0, comparison)
	require.Empty(t, st.If)
	require.Empty(t, st.ContinueOnError)
	require.Equal(t, map[string]string{
		"RESULT_PREFLIGHT": "${{ needs.preflight.result }}",
		"RESULT_LEGS":      "${{ needs.reproducible-build.result }}",
	}, st.Env, "the first step reads the results of preflight and the legs")
	run := func(preflight, legs string) error {
		cmd := exec.Command("bash", "-e", "-c", st.Run)
		cmd.Env = append(os.Environ(), "RESULT_PREFLIGHT="+preflight, "RESULT_LEGS="+legs)
		return cmd.Run()
	}
	require.NoError(t, run("success", "success"))
	for _, result := range []string{"failure", "cancelled", "skipped", ""} {
		require.Error(t, run("success", result), "the legs' result %q fails the comparison", result)
		require.Error(t, run(result, "success"), "preflight's result %q fails the comparison", result)
	}
}

func TestCIBuildsTheReleaseTwiceAndCompares(t *testing.T) {
	jobs := loadReproJobs(t, ciWorkflowFile)
	build, ok := jobs[reproBuildJob]
	require.True(t, ok, "ci.yml has the %s job", reproBuildJob)
	var matrix map[string][]string
	require.NoError(t, build.Strategy.Matrix.Decode(&matrix))
	require.Equal(t, map[string][]string{"repro_leg": {"a", "b"}}, matrix)
	require.Empty(t, build.ContinueOnError)
	leg := requireReproLeg(t, build, `"$LEG"`, "${{ matrix.repro_leg == 'b' && '10002' || '10001' }}")
	require.Equal(t, "${{ matrix.repro_leg }}", build.Steps[leg].Env["LEG"])
	upload := -1
	for i, st := range build.Steps {
		if strings.HasPrefix(st.Uses, "actions/upload-artifact@") {
			upload = i
			require.Equal(t, "reproducible-${{ matrix.repro_leg }}", st.With["name"])
			require.Equal(t, "error", st.With["if-no-files-found"])
		}
	}
	require.Greater(t, upload, leg, "each leg uploads its output")

	compare, ok := jobs[reproCompareJob]
	require.True(t, ok, "ci.yml has the %s job", reproCompareJob)
	require.True(t, compare.needs(reproBuildJob), "the comparison waits for both legs")
	comparison := requireReproCompare(t, compare)

	// The toolchain job skips whenever ghcr.io holds the image. A job that
	// needs another behind a skipped one skips too, unless its if: has a
	// status function, and the gate fails a skip on a merge.
	for _, id := range []string{reproBuildJob, reproCompareJob} {
		require.True(t, jobs[id].needs("preflight"), "%s reads preflight's verdict", id)
		require.True(t, jobs[id].needs(toolchainJobID), "%s reads the toolchain job's result", id)
		require.True(t, strings.HasPrefix(jobs[id].If, "${{ "+toolchainGuard), "%s runs when the toolchain job skipped: %q", id, jobs[id].If)
	}
	requireReproResults(t, compare, comparison)

	for _, id := range []string{reproBuildJob, reproCompareJob} {
		require.True(t, jobs[ciGateJobID].needs(id), "CI Gate waits for %s", id)
		require.True(t, jobs[failureIssueJob].needs(id), "a failed nightly %s is reported", id)
		require.Contains(t, jobs[id].If, "github.event_name != 'pull_request'", "%s runs on every merge", id)
	}
}

func TestReleasePublishesOnlyWhatComparedEqual(t *testing.T) {
	jobs := loadReproJobs(t, releaseWorkflowFile)
	other, ok := jobs[reproBuildJob]
	require.True(t, ok, "release.yml builds the second leg in a job of its own")
	require.Equal(t, map[string]string{"contents": "read", "packages": "read"}, other.Permissions)
	require.Equal(t, "refs/tags/${{ inputs.tag || github.ref_name }}", other.Steps[0].With["ref"], "both legs build the tag")
	requireReproLeg(t, other, "b", "10002")

	release := jobs["release"]
	require.True(t, release.needs(reproBuildJob))
	require.Empty(t, release.If, "a failed second leg skips the release")
	build := requireReproLeg(t, release, "a", "")
	compare := requireReproCompare(t, release)
	require.Greater(t, compare, build)
	for _, publish := range []string{releaseAssetsScript + " push-images", "gh release create"} {
		require.Greater(t, release.step(publish), compare, "%q runs only after the comparison passes", publish)
	}
	for _, i := range []int{release.step(releaseAssetsScript + " push-images"), release.step("gh release create")} {
		require.Empty(t, release.Steps[i].If, "a failed comparison skips %q", release.Steps[i].Name)
	}
	create := release.Steps[release.step("gh release create")].Run
	require.Contains(t, create, "$RUNNER_TEMP/reproducible-a/names", "the published files are the compared ones")
	require.Contains(t, create, "reproducible-a/assets/")
}

// reproLeg runs scripts/repro-leg.sh run on a small repository with a command
// that reports the leg's surroundings, and returns the files of its tar.
func reproLeg(t *testing.T, script, repo, bundle, root, leg string) map[string]string {
	t.Helper()
	cmd := exec.Command("bash", script, "run", leg, bundle, "bash", "./report.sh")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "REPRO_LEG_ROOT="+root)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, stderr.String())
	files := map[string]string{}
	r := tar.NewReader(bytes.NewReader(out))
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		require.NoError(t, err)
		if h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(r)
			require.NoError(t, err)
			files[h.Name] = string(b)
		}
	}
}

func TestReproducibleLegsDiffer(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "repro-leg.sh")
	repo := t.TempDir()
	report := `mkdir "$1"
{ pwd; echo "$HOME"; echo "$USER"; umask; date -d @0 +%H%M; } > "$1/report"
npm > "$1/npm"
echo report
`
	require.NoError(t, os.WriteFile(filepath.Join(repo, "report.sh"), []byte(report), 0o600))

	// The bundle's npm: any script the node on PATH runs. A node of the
	// test's own keeps the test off the host's.
	work := t.TempDir()
	npm := filepath.Join(work, "lib", "node_modules", "npm", "bin")
	require.NoError(t, os.MkdirAll(npm, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(work, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(work, "cache"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(npm, "npm-cli.js"), nil, 0o600))
	require.NoError(t, writeExecutable(filepath.Join(work, "bin", "node"),
		[]byte("#!/bin/sh\necho \"$npm_config_offline $npm_config_cache\"\n"), 0o755))
	bundle := filepath.Join(t.TempDir(), "npm.tar")
	out, err := exec.Command("tar", "-cf", bundle, "-C", work, "bin", "lib", "cache").CombinedOutput()
	require.NoError(t, err, string(out))

	root := t.TempDir()
	a, b := reproLeg(t, script, repo, bundle, root, "a"), reproLeg(t, script, repo, bundle, root, "b")
	ra, rb := strings.Fields(a["assets/report"]), strings.Fields(b["assets/report"])
	require.Len(t, ra, 5)
	require.Len(t, rb, 5)
	for i, what := range []string{"checkout path", "home", "user", "umask", "time zone"} {
		require.NotEqual(t, ra[i], rb[i], "the legs differ in %s", what)
	}
	for leg, files := range map[string]map[string]string{"a": a, "b": b} {
		require.Equal(t, "report\n", files["names"], "leg %s keeps what the command printed", leg)
		require.Equal(t, "true "+root+"/repro-leg-"+leg+"/npm/cache\n", files["assets/npm"], "leg %s runs npm offline", leg)
		got := strings.Split(strings.TrimSpace(files["strings"]), "\n")
		r := strings.Fields(files["assets/report"])
		require.Len(t, got, 8)
		require.Equal(t, []string{"--checkout", r[0], "--home", r[1], "--user", r[2], "--host"}, got[:7])
		require.NotEmpty(t, got[7])
	}
}

// TestReproducibleLegRefusals: a leg that cannot be built as the double build
// needs it fails and prints no tar.
func TestReproducibleLegRefusals(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "repro-leg.sh")
	work := t.TempDir()
	bundle := filepath.Join(t.TempDir(), "npm.tar")
	out, err := exec.Command("tar", "-cf", bundle, "-C", work, ".").CombinedOutput()
	require.NoError(t, err, string(out))
	used := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(used, "repro-leg-a"), 0o755))

	for name, c := range map[string]struct {
		root string
		args []string
		want string
	}{
		"no command":        {t.TempDir(), nil, "usage: "},
		"unknown command":   {t.TempDir(), []string{"walk"}, "usage: "},
		"no build command":  {t.TempDir(), []string{"run", "a", bundle}, "usage: run"},
		"unknown leg":       {t.TempDir(), []string{"run", "c", bundle, "true"}, "'c' is not a or b"},
		"no bundle":         {t.TempDir(), []string{"run", "a", bundle + ".none", "true"}, "no npm bundle"},
		"an earlier leg":    {used, []string{"run", "a", bundle, "true"}, "a leg starts from nothing"},
		"no bundle file":    {t.TempDir(), []string{"npm-bundle"}, "usage: npm-bundle"},
		"the build refuses": {t.TempDir(), []string{"run", "a", bundle, "sh", "-c", "echo refused >&2; exit 3"}, "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", append([]string{script}, c.args...)...)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), "REPRO_LEG_ROOT="+c.root)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			require.Error(t, cmd.Run())
			require.Contains(t, stderr.String(), c.want)
			require.Empty(t, stdout.String())
		})
	}
}
