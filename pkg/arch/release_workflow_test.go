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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// #3135 (owner ruling 2015): every version tag on main is published as a
// GitHub release by .github/workflows/release.yml, with the assets of
// handbook gui-projects.md §4 that scripts/release-assets.sh builds. The
// console's CI pins these names and their SHA-256, so a renamed asset or a
// release cut off main breaks it: these tests pin both.
const (
	releaseWorkflowFile = ".github/workflows/release.yml"
	releaseAssetsScript = "scripts/release-assets.sh"
	// releaseOnMainCheck is the step line that fails a tag whose commit is
	// not on main, before anything is built or published.
	// #3462: RELEASE_SHA is the commit of the tag the run publishes, a
	// pushed tag's or the workflow_call/workflow_dispatch input's.
	releaseOnMainCheck = `git merge-base --is-ancestor "$RELEASE_SHA" origin/main`
)

// releaseAssetNames are the assets of release v1.2.3-alpha, in the order
// `release-assets.sh names` prints them.
var releaseAssetNames = []string{
	"platformd-1.2.3-alpha-linux-amd64",
	"platformd-1.2.3-alpha-linux-amd64.sha256",
	"platformd-1.2.3-alpha-linux-amd64.cdx.json",
	"platformd-1.2.3-alpha-linux-arm64",
	"platformd-1.2.3-alpha-linux-arm64.sha256",
	"platformd-1.2.3-alpha-linux-arm64.cdx.json",
	"platformctl-1.2.3-alpha-linux-amd64",
	"platformctl-1.2.3-alpha-linux-amd64.sha256",
	"platformctl-1.2.3-alpha-linux-amd64.cdx.json",
	"platformctl-1.2.3-alpha-linux-arm64",
	"platformctl-1.2.3-alpha-linux-arm64.sha256",
	"platformctl-1.2.3-alpha-linux-arm64.cdx.json",
	"gatewayd-1.2.3-alpha-linux-amd64",
	"gatewayd-1.2.3-alpha-linux-amd64.sha256",
	"gatewayd-1.2.3-alpha-linux-amd64.cdx.json",
	"gatewayd-1.2.3-alpha-linux-arm64",
	"gatewayd-1.2.3-alpha-linux-arm64.sha256",
	"gatewayd-1.2.3-alpha-linux-arm64.cdx.json",
	"go-trusted-platform-server-1.2.3-alpha-linux-amd64.tar.gz",
	"go-trusted-platform-server-1.2.3-alpha-linux-amd64.tar.gz.sha256",
	"go-trusted-platform-server-1.2.3-alpha-linux-amd64.tar.gz.cdx.json",
	"go-trusted-platform-sdk-1.2.3-alpha.tgz",
	"go-trusted-platform-sdk-1.2.3-alpha.tgz.sha256",
	"go-trusted-platform-sdk-1.2.3-alpha.tgz.cdx.json",
}

type releaseStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Run  string            `yaml:"run"`
}

type releaseJob struct {
	Permissions map[string]string `yaml:"permissions"`
	Steps       []releaseStep     `yaml:"steps"`
}

type releaseWorkflow struct {
	On          map[string]map[string]any `yaml:"on"`
	Permissions map[string]string         `yaml:"permissions"`
	Jobs        map[string]releaseJob     `yaml:"jobs"`
}

func loadReleaseWorkflow(t *testing.T) (releaseWorkflow, releaseJob) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), releaseWorkflowFile))
	require.NoError(t, err)
	var wf releaseWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	require.Len(t, wf.Jobs, 1, "%s has one job", releaseWorkflowFile)
	job, ok := wf.Jobs["release"]
	require.True(t, ok, "%s's job is `release`", releaseWorkflowFile)
	return wf, job
}

// stepIndex is the index of the first step whose run holds s, or -1.
func stepIndex(job releaseJob, s string) int {
	for i, st := range job.Steps {
		if strings.Contains(st.Run, s) {
			return i
		}
	}
	return -1
}

// #3462: besides a pushed v* tag, release.yml runs when release-on-push.yml
// calls it with the tag it pushed (workflow_call) or by hand on an existing
// tag (workflow_dispatch), each with one required string input `tag`.
func TestReleaseWorkflowRunsOnVersionTagsOnly(t *testing.T) {
	wf, _ := loadReleaseWorkflow(t)
	tagInput := map[string]any{"tag": map[string]any{
		"description": "the version tag v<major>.<minor>.<patch>[-<pre>] to publish, already pushed",
		"required":    true,
		"type":        "string",
	}}
	require.Equal(t, map[string]map[string]any{
		"push":              {"tags": []any{"v*"}},
		"workflow_call":     {"inputs": tagInput},
		"workflow_dispatch": {"inputs": tagInput},
	}, wf.On, "%s triggers on a pushed v* tag, a call with a tag and a dispatch with a tag, and nothing else", releaseWorkflowFile)
}

// #3462: on a call or a dispatch the tag and its commit are the input's,
// never the caller's ref and sha: the checkout is the tag, the tag check
// reads RELEASE_TAG, and no step reads GITHUB_SHA or GITHUB_REF_NAME.
func TestReleaseWorkflowPublishesTheInputTag(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), releaseWorkflowFile))
	require.NoError(t, err)
	for _, banned := range []string{"GITHUB_SHA", "GITHUB_REF_NAME", "github.sha"} {
		require.NotContains(t, string(data), banned, "%s publishes the input tag's commit, not the caller's", releaseWorkflowFile)
	}
	_, job := loadReleaseWorkflow(t)
	require.Equal(t, "refs/tags/${{ inputs.tag || github.ref_name }}", job.Steps[0].With["ref"], "the checkout is the tag")
	check := stepIndex(job, releaseOnMainCheck)
	require.GreaterOrEqual(t, check, 0)
	run := job.Steps[check].Run
	require.Contains(t, run, "tag=$RELEASE_TAG")
	require.Contains(t, run, `RELEASE_SHA=$(git rev-parse --verify "refs/tags/$tag^{commit}")`)
	require.Contains(t, run, `[ "$(git rev-parse HEAD)" = "$RELEASE_SHA" ]`, "the checkout is the tag's commit")
	require.Contains(t, run, `echo "RELEASE_SHA=$RELEASE_SHA" >> "$GITHUB_ENV"`)
}

func TestReleaseWorkflowPublishesOnlyATagOnMain(t *testing.T) {
	_, job := loadReleaseWorkflow(t)
	check := stepIndex(job, releaseOnMainCheck)
	require.GreaterOrEqual(t, check, 0, "%s runs %q", releaseWorkflowFile, releaseOnMainCheck)
	for _, later := range []string{
		releaseAssetsScript + " build",
		releaseAssetsScript + " push-images",
		"gh release create",
	} {
		i := stepIndex(job, later)
		require.Greater(t, i, check, "%s runs %q after the tag-on-main check", releaseWorkflowFile, later)
	}
}

func TestReleaseWorkflowPermissionsAreLeast(t *testing.T) {
	wf, job := loadReleaseWorkflow(t)
	require.Equal(t, map[string]string{"contents": "read"}, wf.Permissions)
	require.Equal(t, map[string]string{"contents": "write", "packages": "write", "actions": "read"}, job.Permissions)
}

func TestReleaseWorkflowPinsEveryActionBySHA(t *testing.T) {
	_, job := loadReleaseWorkflow(t)
	pinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	for _, st := range job.Steps {
		if st.Uses != "" {
			require.Regexp(t, pinned, st.Uses, "%s pins %s by its full SHA", releaseWorkflowFile, st.Uses)
		}
	}
}

// Published assets are immutable (release-versioning.md §3): the workflow
// creates a release once and never replaces, uploads to or deletes one.
func TestReleaseWorkflowNeverOverwritesARelease(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), releaseWorkflowFile))
	require.NoError(t, err)
	text := string(data)
	for _, banned := range []string{"--clobber", "gh release upload", "gh release delete", "gh release edit", "--force"} {
		require.NotContains(t, text, banned, "%s never overwrites a published release", releaseWorkflowFile)
	}
	_, job := loadReleaseWorkflow(t)
	create := job.Steps[stepIndex(job, "gh release create")].Run
	require.Contains(t, create, "--verify-tag")
	require.Contains(t, create, "--prerelease")
	require.Contains(t, create, "*-alpha*", "an -alpha version is published as a pre-release")
	require.GreaterOrEqual(t, stepIndex(job, `gh release view "$TAG"`), 0, "%s fails when the release exists", releaseWorkflowFile)
}

func TestReleaseAssetNamesArePinned(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "names", "1.2.3-alpha")
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err)
	require.Equal(t, releaseAssetNames, strings.Split(strings.TrimRight(string(out), "\n"), "\n"))

	bad := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "names", "v1.2.3")
	bad.Dir = root
	require.Error(t, bad.Run(), "a version with its v prefix is refused")
}

// releaseScript runs release-assets.sh from the repository's root.
func releaseScript(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", append([]string{filepath.Join(root, releaseAssetsScript)}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("release-assets.sh %s: %w: %s", args[0], err, stderr.String())
	}
	return string(out), nil
}

// sbomDoc is what the tests read of a CycloneDX JSON SBOM.
type sbomDoc struct {
	BOMFormat  string `json:"bomFormat"`
	Components []struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Licenses []struct {
			License struct {
				ID string `json:"id"`
			} `json:"license"`
		} `json:"licenses"`
	} `json:"components"`
}

// #3458: the pinned syft reads a built binary, here this test's own, and the
// SBOM lists a module linked into it with its version and licence.
func TestReleaseAssetsSBOMListsALinkedModule(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	want, err := exec.Command("go", "list", "-C", repoRoot(t), "-m", "-f", "{{.Version}}", "github.com/stretchr/testify").Output()
	require.NoError(t, err)
	out := filepath.Join(t.TempDir(), "arch.cdx.json")
	_, err = releaseScript(t, nil, "sbom", "1.2.3-alpha", "arch", self, out)
	require.NoError(t, err)
	var doc sbomDoc
	require.NoError(t, json.Unmarshal(readFile(t, out), &doc))
	require.Equal(t, "CycloneDX", doc.BOMFormat)
	found := false
	for _, c := range doc.Components {
		if c.Name != "github.com/stretchr/testify" {
			continue
		}
		found = true
		require.Equal(t, strings.TrimSpace(string(want)), c.Version)
		var ids []string
		for _, l := range c.Licenses {
			ids = append(ids, l.License.ID)
		}
		require.Contains(t, ids, "MIT", "testify's own licence, beside those of the code it vendors")
	}
	require.True(t, found, "the SBOM lists testify, which this binary links")
}

// #3458: every asset the release publishes has an SBOM beside it, which the
// build writes and checks; the names are those of TestReleaseAssetNamesArePinned.
func TestReleaseWorkflowPublishesAnSBOMPerAsset(t *testing.T) {
	names := map[string]bool{}
	for _, n := range releaseAssetNames {
		names[n] = true
	}
	for n := range names {
		if !strings.HasSuffix(n, ".sha256") && !strings.HasSuffix(n, ".cdx.json") {
			require.True(t, names[n+".cdx.json"], "%s has an SBOM", n)
		}
	}
	_, job := loadReleaseWorkflow(t)
	build := stepIndex(job, releaseAssetsScript+" build")
	require.Contains(t, job.Steps[build].Run, `> "$RUNNER_TEMP/assets"`)
	require.Contains(t, job.Steps[stepIndex(job, "gh release create")].Run, `done < "$RUNNER_TEMP/assets"`,
		"every name the build prints, SBOMs included, is published")
}

// #3458: each image's SBOM is read from ghcr.io by the digest it was pushed
// with, and a list that does not name every image is refused.
func TestReleaseAssetsWritesAnSBOMPerImage(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "scanned")
	stub := func(name, body string) string {
		f := filepath.Join(bin, name)
		require.NoError(t, os.WriteFile(f, []byte("#!/bin/sh\n"+body+"\n"), 0o700)) // #nosec G306 -- a stub the test runs
		return f
	}
	stub("docker", "cat >/dev/null")
	env := []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "GHCR_TOKEN=token",
		"SYFT=" + stub("syft", `echo "$3" >> '`+log+`'
echo '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"library","name":"bash","version":"5"}]}'`),
	}
	toolchain := "ghcr.io/o/r/toolchain@sha256:" + strings.Repeat("a", 64)
	it := "ghcr.io/o/r/ci-it@sha256:" + strings.Repeat("b", 64)
	run := func(t *testing.T, env []string, images string) (string, string, error) {
		t.Helper()
		list := filepath.Join(t.TempDir(), "images")
		require.NoError(t, os.WriteFile(list, []byte(images), 0o600))
		dir := filepath.Join(t.TempDir(), "sboms")
		out, err := releaseScript(t, env, "image-sboms", "1.2.3-alpha", list, dir)
		return dir, out, err
	}

	dir, out, err := run(t, env, toolchain+"\n"+it+"\n")
	require.NoError(t, err)
	want := []string{
		"go-trusted-platform-toolchain-image-1.2.3-alpha.cdx.json",
		"go-trusted-platform-ci-it-image-1.2.3-alpha.cdx.json",
	}
	require.Equal(t, want, strings.Fields(out))
	require.Equal(t, "registry:"+toolchain+"\nregistry:"+it+"\n", string(readFile(t, log)), "syft reads the pushed digests")
	for i, digit := range []string{"a", "b"} {
		require.Contains(t, string(readFile(t, filepath.Join(dir, want[i]))), strings.Repeat(digit, 64), "the SBOM names the image's digest")
	}

	for name, c := range map[string]struct{ images, want string }{
		"a missing image":  {toolchain + "\n", "does not name each image of the release"},
		"an unknown image": {toolchain + "\n" + it + "\n" + strings.Replace(it, "ci-it", "other", 1) + "\n", "does not name each image of the release"},
		"a tag":            {toolchain + "\nghcr.io/o/r/ci-it:1.2.3-alpha\n", "is not an image on ghcr.io by its digest"},
		"an empty list":    {"", "usage: release-assets.sh image-sboms"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := run(t, env, c.images)
			require.ErrorContains(t, err, c.want)
		})
	}
	t.Run("a failed scan", func(t *testing.T) {
		failing := append(append([]string{}, env...), "SYFT="+stub("syft-fails", "exit 1"))
		_, _, err := run(t, failing, toolchain+"\n"+it+"\n")
		require.ErrorContains(t, err, "syft cannot read go-trusted-platform-toolchain-image")
	})
	t.Run("no token", func(t *testing.T) {
		_, _, err := run(t, append(append([]string{}, env...), "GHCR_TOKEN="), toolchain+"\n"+it+"\n")
		require.ErrorContains(t, err, "GHCR_TOKEN is not set")
	})
}

// #3458: push-images prints the digest each image has in the repository it was
// pushed to, which its SBOM is read by, not that of the CI cache it came from,
// and refuses an image the daemon records no such digest for.
func TestReleaseAssetsPushImagesPrintsThePushedDigest(t *testing.T) {
	bin := t.TempDir()
	cache := "ghcr.io/o/r/cache@sha256:" + strings.Repeat("c", 64)
	digest := "@sha256:" + strings.Repeat("a", 64)
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
case "$1 $2 $3" in
  "login "*) cat >/dev/null ;;
  "manifest inspect "*) exit 1 ;;
  "image inspect --format")
    echo '`+cache+`'
    [ -n "$NO_DIGEST" ] || echo "${5%:*}`+digest+`"
    echo '`+cache+`' ;;
esac
`), 0o700)) // #nosec G306 -- a stub the test runs
	env := []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "GHCR_TOKEN=token", "GITHUB_REPOSITORY=O/R",
		"APK_INDEX_SUM=0", "APT_REFRESH=0", "NO_DIGEST=",
	}
	out, err := releaseScript(t, env, "push-images", "1.2.3-alpha")
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/o/r/toolchain"+digest+"\nghcr.io/o/r/ci-it"+digest+"\n", out)

	out, err = releaseScript(t, append(env, "NO_DIGEST=1"), "push-images", "1.2.3-alpha")
	require.ErrorContains(t, err, "records no digest for ghcr.io/o/r/toolchain:1.2.3-alpha")
	require.Empty(t, out)
}

// #3458: the build writes the SBOMs of the assets, so it runs before the
// release is created.
func TestReleaseSBOMsAreMadeBeforeTheRelease(t *testing.T) {
	_, job := loadReleaseWorkflow(t)
	build := stepIndex(job, releaseAssetsScript+" build")
	require.GreaterOrEqual(t, build, 0)
	require.Greater(t, stepIndex(job, "gh release create"), build)
}

// #3146: the integration image's tag hashes APT_REFRESH, which follows
// Debian's live indexes, so the release names main's image with the keys
// main's CI recorded for the tagged commit (artifact ci-it-keys), checked by
// `release-assets.sh it-keys`, before the build and before the pull.
func TestReleaseWorkflowNamesTheIntegrationImageMainsCIRecorded(t *testing.T) {
	_, job := loadReleaseWorkflow(t)
	download := stepIndex(job, "--name ci-it-keys")
	keys := stepIndex(job, releaseAssetsScript+" it-keys")
	pull := stepIndex(job, "scripts/ci-image-cache.sh pull it")
	build := stepIndex(job, releaseAssetsScript+" build")
	push := stepIndex(job, releaseAssetsScript+" push-images")
	require.GreaterOrEqual(t, download, 0, "%s downloads ci-it-keys from main's CI run", releaseWorkflowFile)
	require.Contains(t, job.Steps[download].Run, `--commit "$RELEASE_SHA"`, "the keys are those of the tagged commit")
	require.Contains(t, job.Steps[download].Run, "--branch main", "the keys come from a run on main")
	require.Equal(t, download, keys, "the downloaded keys are checked by it-keys in the same step")
	require.Contains(t, job.Steps[keys].Run, `>> "$GITHUB_ENV"`, "the checked keys reach every later step")
	require.Greater(t, pull, keys, "the integration image is pulled with the recorded keys")
	require.Greater(t, build, pull, "the image is named before the build can change the checkout")
	require.Greater(t, push, build)
	require.Contains(t, job.Steps[push].Run, "git status --porcelain", "the push fails when the build moved the tag")
	require.Equal(t, -1, stepIndex(job, "apt-refresh-key.sh"), "the release never re-reads Debian's indexes")
}

// #3146: ci.yml's integration-image job records the keys its tag hashed on
// main, where the release reads them.
func TestCIRecordsTheIntegrationImageKeysOnMain(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	var wf struct {
		Jobs map[string]struct {
			Steps []releaseStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &wf))
	steps := wf.Jobs["integration-image"].Steps
	job := releaseJob{Steps: steps}
	name := stepIndex(job, "make -s it-image")
	record := stepIndex(job, "ci-it-keys.env")
	require.GreaterOrEqual(t, name, 0)
	require.Greater(t, record, name, "the keys are recorded after the job names the image")
	for _, k := range []string{"APK_INDEX_SUM=", "APT_REFRESH=", "IT_IMAGE="} {
		require.Contains(t, steps[record].Run, k)
	}
	upload := -1
	for i, st := range steps {
		if st.With["name"] == "ci-it-keys" {
			upload = i
		}
	}
	require.Greater(t, upload, record, "integration-image uploads ci-it-keys")
	require.True(t, strings.HasPrefix(steps[upload].Uses, "actions/upload-artifact@"))
	require.Equal(t, "ci-it-keys.env", path.Base(steps[upload].With["path"]))
	for _, i := range []int{record, upload} {
		require.Contains(t, steps[i].If, "github.ref == 'refs/heads/main'", "only main records the keys")
	}
}

func TestReleaseAssetsItKeys(t *testing.T) {
	root := repoRoot(t)
	run := func(t *testing.T, env []string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(root, releaseAssetsScript)}, args...)...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.Output()
		return string(out), err
	}
	mk := exec.Command("make", "-s", "it-image")
	mk.Dir = root
	mk.Env = append(os.Environ(), "APK_INDEX_SUM=none", "APT_REFRESH=0123abcd")
	out, err := mk.Output()
	require.NoError(t, err)
	image := strings.TrimSpace(string(out))
	require.Contains(t, image, ":")

	write := func(t *testing.T, body string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "ci-it-keys.env")
		require.NoError(t, os.WriteFile(f, []byte(body), 0o600))
		return f
	}

	t.Run("main's keys name main's image", func(t *testing.T) {
		f := write(t, "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\nIT_IMAGE="+image+"\n")
		// The runner's own key must not leak in: it-keys uses the recorded one.
		got, err := run(t, []string{"APT_REFRESH=ffff"}, "it-keys", f)
		require.NoError(t, err)
		require.Equal(t, "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\n", got)
	})
	for name, body := range map[string]string{
		"a moved key":      "APK_INDEX_SUM=none\nAPT_REFRESH=99999999\nIT_IMAGE=" + image + "\n",
		"another image":    "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\nIT_IMAGE=go-trusted-platform-ci-it:0000000000000000\n",
		"an unknown key":   "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\nIT_IMAGE=" + image + "\nPATH=/tmp\n",
		"a key set twice":  "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\nAPT_REFRESH=0123abcd\nIT_IMAGE=" + image + "\n",
		"a missing key":    "APT_REFRESH=0123abcd\nIT_IMAGE=" + image + "\n",
		"a shell value":    "APK_INDEX_SUM=$(id)\nAPT_REFRESH=0123abcd\nIT_IMAGE=" + image + "\n",
		"a line not a key": "APK_INDEX_SUM=none\nAPT_REFRESH=0123abcd\nIT_IMAGE=" + image + "\njunk\n",
		"an empty file":    "",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, nil, "it-keys", write(t, body))
			require.Error(t, err, "it-keys refuses %s", name)
		})
	}
	_, err = run(t, nil, "it-keys", filepath.Join(t.TempDir(), "absent.env"))
	require.Error(t, err, "it-keys fails closed when main's CI recorded nothing")
}
