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
	"os"
	"os/exec"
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
	releaseOnMainCheck = `git merge-base --is-ancestor "$GITHUB_SHA" origin/main`
)

// releaseAssetNames are the assets of release v1.2.3-alpha, in the order
// `release-assets.sh names` prints them.
var releaseAssetNames = []string{
	"platformd-1.2.3-alpha-linux-amd64",
	"platformd-1.2.3-alpha-linux-amd64.sha256",
	"platformd-1.2.3-alpha-linux-arm64",
	"platformd-1.2.3-alpha-linux-arm64.sha256",
	"platformctl-1.2.3-alpha-linux-amd64",
	"platformctl-1.2.3-alpha-linux-amd64.sha256",
	"platformctl-1.2.3-alpha-linux-arm64",
	"platformctl-1.2.3-alpha-linux-arm64.sha256",
	"gatewayd-1.2.3-alpha-linux-amd64",
	"gatewayd-1.2.3-alpha-linux-amd64.sha256",
	"gatewayd-1.2.3-alpha-linux-arm64",
	"gatewayd-1.2.3-alpha-linux-arm64.sha256",
	"go-trusted-platform-server-1.2.3-alpha-linux-amd64.tar.gz",
	"go-trusted-platform-server-1.2.3-alpha-linux-amd64.tar.gz.sha256",
	"go-trusted-platform-sdk-1.2.3-alpha.tgz",
	"go-trusted-platform-sdk-1.2.3-alpha.tgz.sha256",
}

type releaseStep struct {
	Name string `yaml:"name"`
	Uses string `yaml:"uses"`
	Run  string `yaml:"run"`
}

type releaseJob struct {
	Permissions map[string]string `yaml:"permissions"`
	Steps       []releaseStep     `yaml:"steps"`
}

type releaseWorkflow struct {
	On          map[string]map[string][]string `yaml:"on"`
	Permissions map[string]string              `yaml:"permissions"`
	Jobs        map[string]releaseJob          `yaml:"jobs"`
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

func TestReleaseWorkflowRunsOnVersionTagsOnly(t *testing.T) {
	wf, _ := loadReleaseWorkflow(t)
	require.Equal(t, map[string]map[string][]string{"push": {"tags": {"v*"}}}, wf.On,
		"%s triggers on a pushed v* tag and nothing else", releaseWorkflowFile)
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
	require.Equal(t, map[string]string{"contents": "write", "packages": "write"}, job.Permissions)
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
