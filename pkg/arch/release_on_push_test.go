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

// #3462 (handbook release-versioning.md §5, owner ruling 2123): every green
// push to main publishes an -alpha pre-release. release-on-push.yml tags the
// commit main's CI passed with the version scripts/release-alpha-next.sh
// prints and calls release.yml with the tag. These tests pin the trigger,
// the no-force tag push, the concurrency group and the version rule.
const (
	releaseOnPushWorkflowFile = ".github/workflows/release-on-push.yml"
	releaseAlphaNextScript    = "scripts/release-alpha-next.sh"
	// releaseOnPushIf is the tag job's condition: CI passed, on a push.
	releaseOnPushIf = "github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'"
	// releaseOnPushTagPush is the tag push: the commit CI passed, a new
	// ref, no force (no +, no --force), so an existing tag fails it.
	releaseOnPushTagPush = `git push origin "$HEAD_SHA:refs/tags/$tag"`
)

type releaseOnPushJob struct {
	If          string            `yaml:"if"`
	Needs       string            `yaml:"needs"`
	RunsOn      string            `yaml:"runs-on"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Uses        string            `yaml:"uses"`
	With        map[string]string `yaml:"with"`
	Steps       []struct {
		Uses string            `yaml:"uses"`
		With map[string]string `yaml:"with"`
		Env  map[string]string `yaml:"env"`
		Run  string            `yaml:"run"`
	} `yaml:"steps"`
}

type releaseOnPushWorkflow struct {
	Name        string                         `yaml:"name"`
	On          map[string]map[string][]string `yaml:"on"`
	Concurrency map[string]any                 `yaml:"concurrency"`
	Permissions map[string]string              `yaml:"permissions"`
	Jobs        map[string]releaseOnPushJob    `yaml:"jobs"`
}

func loadReleaseOnPushWorkflow(t *testing.T) (releaseOnPushWorkflow, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), releaseOnPushWorkflowFile))
	require.NoError(t, err)
	var wf releaseOnPushWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf, string(data)
}

// The workflow runs when CI completes on main, and its tag job only when
// that run passed on a push (never a pull_request, merge_group or schedule
// run, never a failed one). workflow_run matches CI by its name, so ci.yml
// must keep `name: CI`.
func TestReleaseOnPushRunsOnGreenPushCIOnMain(t *testing.T) {
	wf, _ := loadReleaseOnPushWorkflow(t)
	require.Equal(t, map[string]map[string][]string{"workflow_run": {
		"workflows": {"CI"},
		"types":     {"completed"},
		"branches":  {"main"},
	}}, wf.On, "%s runs on a completed CI run on main and nothing else", releaseOnPushWorkflowFile)
	require.Equal(t, releaseOnPushIf, wf.Jobs["tag"].If)

	ci, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	var name struct {
		Name string `yaml:"name"`
	}
	require.NoError(t, yaml.Unmarshal(ci, &name))
	require.Equal(t, "CI", name.Name, "workflow_run names ci.yml by its name")
}

// One run at a time, never cancelled: each run reads the tags the last
// one pushed.
func TestReleaseOnPushConcurrency(t *testing.T) {
	wf, _ := loadReleaseOnPushWorkflow(t)
	require.Equal(t, map[string]any{"group": "release-on-push", "cancel-in-progress": false}, wf.Concurrency)
}

// The tag job checks out the commit CI passed with every tag, asks the
// version script, and pushes the tag on that commit without force.
func TestReleaseOnPushTagsWithoutForce(t *testing.T) {
	wf, text := loadReleaseOnPushWorkflow(t)
	require.Equal(t, map[string]string{"contents": "read"}, wf.Permissions)
	tag := wf.Jobs["tag"]
	require.Equal(t, map[string]string{"contents": "write", "actions": "read"}, tag.Permissions, "contents: write is on the tag job only")
	require.Equal(t, "${{ steps.tag.outputs.tag }}", tag.Outputs["tag"])
	require.Len(t, tag.Steps, 2)

	pinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	co := tag.Steps[0]
	require.True(t, strings.HasPrefix(co.Uses, "actions/checkout@"))
	require.Regexp(t, pinned, co.Uses, "%s pins %s by its full SHA", releaseOnPushWorkflowFile, co.Uses)
	require.Equal(t, "${{ github.event.workflow_run.head_sha }}", co.With["ref"], "the checkout is the commit CI passed")
	require.Equal(t, "0", co.With["fetch-depth"])
	require.Equal(t, "true", co.With["fetch-tags"])

	st := tag.Steps[1]
	require.Equal(t, "${{ github.event.workflow_run.head_sha }}", st.Env["HEAD_SHA"])
	script := strings.Index(st.Run, releaseAlphaNextScript+` "$HEAD_SHA"`)
	noop := strings.Index(st.Run, `if [ -z "$tag" ]; then`)
	push := strings.Index(st.Run, releaseOnPushTagPush)
	output := strings.Index(st.Run, `echo "tag=$tag" >> "$GITHUB_OUTPUT"`)
	require.GreaterOrEqual(t, script, 0, "the tag comes from %s", releaseAlphaNextScript)
	require.Greater(t, noop, script, "no tag from the script ends the job before the push")
	require.Greater(t, push, noop, "the tag is pushed with %q", releaseOnPushTagPush)
	require.Greater(t, output, push, "only a pushed tag reaches the release job")

	for _, banned := range []string{"--force", "push -f", "tag -f", ":+refs", `"+`, "--delete", "+refs/"} {
		require.NotContains(t, text, banned, "%s never force-pushes, moves or deletes a tag", releaseOnPushWorkflowFile)
	}
}

// The release job calls release.yml with the pushed tag and grants its job
// exactly the permissions that job declares.
func TestReleaseOnPushCallsTheRelease(t *testing.T) {
	wf, _ := loadReleaseOnPushWorkflow(t)
	rel := wf.Jobs["release"]
	require.Equal(t, "./"+releaseWorkflowFile, rel.Uses)
	require.Equal(t, "tag", rel.Needs)
	require.Equal(t, "needs.tag.outputs.tag != ''", rel.If)
	require.Equal(t, map[string]string{"tag": "${{ needs.tag.outputs.tag }}"}, rel.With)
	_, job := loadReleaseWorkflow(t)
	require.Equal(t, job.Permissions, rel.Permissions)
	require.Len(t, wf.Jobs, 2)
}

// releaseGit runs git in dir, isolated from the user's and system config.
func releaseGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = releaseGitEnv(dir)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func releaseGitEnv(dir string) []string {
	return append(os.Environ(),
		"HOME="+dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
	)
}

func TestReleaseAlphaNextVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// tags names the tag on each commit c1, c2, c3 (a linear history).
		tags   map[string][]string
		commit string
		want   string
		fails  bool
		// failArg makes every git call with this argument fail (exit 128).
		failArg string
	}{
		{name: "an alpha bumps PATCH", tags: map[string][]string{"c1": {"v0.2.0-alpha"}}, commit: "c2", want: "v0.2.1-alpha"},
		{name: "the forge's tags: the first push after v0.2.1-alpha", tags: map[string][]string{"c1": {"v0.2.0-alpha"}, "c2": {"v0.2.1-alpha"}}, commit: "c3", want: "v0.2.2-alpha"},
		{name: "a release bumps PATCH, -alpha", tags: map[string][]string{"c1": {"v0.2.1"}}, commit: "c2", want: "v0.2.2-alpha"},
		{name: "a commit already tagged is a no-op", tags: map[string][]string{"c2": {"v0.2.0-alpha"}}, commit: "c2", want: ""},
		{name: "a hand release tag is a no-op", tags: map[string][]string{"c1": {"v0.2.0-alpha"}, "c2": {"v0.3.0"}}, commit: "c2", want: ""},
		{name: "a green commit older than the last alpha takes its own next alpha", tags: map[string][]string{"c2": {"v0.2.0-alpha"}}, commit: "c1", want: "v0.2.1-alpha"},
		{name: "two commits whose CI ends out of order: the earlier takes the next alpha", tags: map[string][]string{"c1": {"v0.2.0-alpha"}, "c3": {"v0.2.1-alpha"}}, commit: "c2", want: "v0.2.2-alpha"},
		{name: "a release sorts above its alpha", tags: map[string][]string{"c1": {"v0.2.1"}, "c2": {"v0.2.1-alpha"}}, commit: "c3", want: "v0.2.2-alpha"},
		{name: "an alpha older than its release is not the last tag", tags: map[string][]string{"c1": {"v0.2.1-alpha"}, "c3": {"v0.2.1"}}, commit: "c2", want: ""},
		{name: "a release covers the commit below a higher alpha", tags: map[string][]string{"c2": {"v0.2.0"}, "c3": {"v0.2.1-alpha"}}, commit: "c1", want: ""},
		{name: "versions sort as numbers", tags: map[string][]string{"c1": {"v0.10.0"}, "c2": {"v0.9.0"}}, commit: "c3", want: "v0.10.1-alpha"},
		{name: "other tags are not versions", tags: map[string][]string{"c1": {"v0.2.0", "vnext", "sdk/go/v9.0.0"}}, commit: "c2", want: "v0.2.1-alpha"},
		{name: "no version tag fails", tags: map[string][]string{"c1": {"sdk/go/v0.1.0"}}, commit: "c2", fails: true},
		{name: "a failing git tag --points-at fails", tags: map[string][]string{"c2": {"v0.2.0-alpha"}}, commit: "c2", failArg: "--points-at", fails: true},
		{name: "a failing git tag --list fails", tags: map[string][]string{"c1": {"v0.2.0"}}, commit: "c2", failArg: "--sort=-v:refname", fails: true},
		{name: "a failing git merge-base fails", tags: map[string][]string{"c1": {"v0.2.0"}}, commit: "c2", failArg: "merge-base", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, sha := releaseHistory(t, tc.tags)
			out, err := runReleaseAlphaNext(t, dir, sha[tc.commit], tc.failArg)
			if tc.fails {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, out)
			require.NotContains(t, out, "+", "a version never carries +metadata")
		})
	}
}

// TestReleaseAlphaNextOutOfOrder runs the release of two green pushes whose
// CI ends out of order: the later commit is tagged first, and the earlier
// one still gets its own pre-release, once.
func TestReleaseAlphaNextOutOfOrder(t *testing.T) {
	dir, sha := releaseHistory(t, map[string][]string{"c1": {"v0.2.0-alpha"}})
	for _, step := range []struct{ commit, want string }{
		{"c3", "v0.2.1-alpha"},
		{"c2", "v0.2.2-alpha"},
		{"c2", ""},
		{"c3", ""},
	} {
		out, err := runReleaseAlphaNext(t, dir, sha[step.commit], "")
		require.NoError(t, err)
		require.Equal(t, step.want, out, "release of %s", step.commit)
		if out != "" {
			releaseGit(t, dir, "tag", out, sha[step.commit])
		}
	}
}

// releaseHistory makes a repository with the linear history c1, c2, c3 and
// the tags on each commit.
func releaseHistory(t *testing.T, tags map[string][]string) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	releaseGit(t, dir, "init", "-q", "-b", "main")
	sha := map[string]string{}
	for _, c := range []string{"c1", "c2", "c3"} {
		releaseGit(t, dir, "commit", "-q", "--allow-empty", "-m", c)
		sha[c] = releaseGit(t, dir, "rev-parse", "HEAD")
		for _, tg := range tags[c] {
			releaseGit(t, dir, "tag", tg, sha[c])
		}
	}
	return dir, sha
}

// runReleaseAlphaNext runs the script on commit in dir and returns its
// trimmed output. A failArg puts a git ahead on PATH that runs the real git
// for every call and then fails (exit 128) a call carrying that argument:
// the failed call has printed its whole output first, so a script that
// ignores the exit status reads a valid result and goes on.
func runReleaseAlphaNext(t *testing.T, dir, commit, failArg string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), releaseAlphaNextScript), commit)
	cmd.Dir = dir
	cmd.Env = releaseGitEnv(dir)
	if failArg != "" {
		realGit, err := exec.LookPath("git")
		require.NoError(t, err)
		bin := t.TempDir()
		wrapper := "#!/usr/bin/env bash\nrc=0\n\"$RELEASE_REAL_GIT\" \"$@\" || rc=$?\nfor a in \"$@\"; do\n\tif [ \"$a\" = \"$RELEASE_FAIL_ARG\" ]; then echo \"git: failing $a\" >&2; exit 128; fi\ndone\nexit $rc\n"
		require.NoError(t, writeExecutable(filepath.Join(bin, "git"), []byte(wrapper), 0o755))
		cmd.Env = append(cmd.Env,
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"RELEASE_FAIL_ARG="+failArg,
			"RELEASE_REAL_GIT="+realGit,
		)
	}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}
