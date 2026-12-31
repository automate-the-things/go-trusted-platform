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
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// A push to main that changes documentation only runs preflight, Lint, Lint
// Gates, Signatures and CI Gate (#4069, ci-template v1.87.0). Preflight's diff
// step decides it (docs_push), the other jobs skip on it, CI Gate accepts
// those skips on such a push only, three workflows start no run and
// release-on-push publishes nothing. These tests run the text of the steps
// read from the workflows.
const (
	docsPushEnv        = "DOCS_PUSH"
	docsPushCondition  = "needs.preflight.outputs.docs_push != 'true'"
	docsOnlyCondition  = "needs.preflight.outputs.docs_only != 'true'"
	docsPushTestToken  = "docs-push-test-token"
	docsPushMainRef    = "refs/heads/main"
	docsPushImageJob   = "Integration image"
	docsPushMaskPrefix = "::add-mask::"
)

type docsPushStep struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

type docsPushJob struct {
	Name    string            `yaml:"name"`
	If      string            `yaml:"if"`
	Env     map[string]string `yaml:"env"`
	Outputs map[string]string `yaml:"outputs"`
	Steps   []docsPushStep    `yaml:"steps"`
}

type docsPushWorkflow struct {
	On   map[string]yaml.Node   `yaml:"on"`
	Env  map[string]string      `yaml:"env"`
	Jobs map[string]docsPushJob `yaml:"jobs"`
}

func loadDocsPushWorkflow(t *testing.T, file string) docsPushWorkflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), file))
	require.NoError(t, err)
	var wf docsPushWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return wf
}

// docsPushStepOf returns the one step of the job that match accepts.
func docsPushStepOf(t *testing.T, job docsPushJob, match func(docsPushStep) bool) docsPushStep {
	t.Helper()
	var found []docsPushStep
	for _, s := range job.Steps {
		if match(s) {
			found = append(found, s)
		}
	}
	require.Len(t, found, 1, "job %q", job.Name)
	return found[0]
}

func docsPushStepID(id string) func(docsPushStep) bool {
	return func(s docsPushStep) bool { return s.ID == id }
}

// runDocsPushStep runs a step's script in dir as the runner does and returns
// its output, the step outputs it wrote and its error.
func runDocsPushStep(t *testing.T, dir, script string, env []string) (string, map[string]string, error) {
	t.Helper()
	outputFile := filepath.Join(t.TempDir(), "output")
	require.NoError(t, os.WriteFile(outputFile, nil, 0o600))
	cmd := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(append(releaseGitEnv(dir), env...), "GITHUB_OUTPUT="+outputFile)
	out, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	outputs := map[string]string{}
	for line := range strings.Lines(string(data)) {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		require.True(t, ok, "output line %q", line)
		outputs[k] = v
	}
	return string(out), outputs, runErr
}

// docsPushCommit writes and removes files in dir and commits the result.
func docsPushCommit(t *testing.T, dir string, write, remove []string) string {
	t.Helper()
	for _, f := range write {
		path := filepath.Join(dir, f)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		old, err := os.ReadFile(path)
		if err != nil {
			require.ErrorIs(t, err, os.ErrNotExist)
		}
		require.NoError(t, os.WriteFile(path, append(old, "changed\n"...), 0o600))
	}
	for _, f := range remove {
		require.NoError(t, os.Remove(filepath.Join(dir, f)))
	}
	releaseGit(t, dir, "add", "-A")
	releaseGit(t, dir, "commit", "-q", "--allow-empty", "-m", "change")
	return releaseGit(t, dir, "rev-parse", "HEAD")
}

func TestDocsPushDiffStep(t *testing.T) {
	t.Parallel()
	wf := loadDocsPushWorkflow(t, ciWorkflowFile)
	preflight := wf.Jobs[scheduleGuardJobID]
	step := docsPushStepOf(t, preflight, docsPushStepID("diff"))
	require.Equal(t, "${{ steps.diff.outputs.docs_push }}", preflight.Outputs["docs_push"])
	for name, want := range map[string]string{
		"EVENT":      "${{ github.event_name }}",
		"REF":        "${{ github.ref }}",
		"BEFORE":     "${{ github.event.before }}",
		"PUSH_SHA":   "${{ github.sha }}",
		"READ_TOKEN": "${{ github.token }}",
	} {
		require.Equal(t, want, step.Env[name], name)
	}

	type commit struct{ write, remove []string }
	docs := []commit{{write: []string{"README.md", "docs/a.txt"}}}
	for _, tc := range []struct {
		name    string
		commits []commit
		event   string // push when empty
		ref     string // main when empty
		before  string // the previous main commit when empty
		want    bool
		// docsOnly is the older docs_only output of a pull request.
		docsOnly bool
	}{
		{name: "one docs commit", commits: docs, want: true},
		{name: "two docs commits in one push", commits: []commit{{write: []string{"README.md"}}, {write: []string{"docs/b/c.png"}}}, want: true},
		{name: "a docs page removed", commits: []commit{{remove: []string{"docs/a.txt"}}}, want: true},
		{name: "one code file", commits: []commit{{write: []string{"pkg/x.go"}}}},
		{name: "a code file beside docs", commits: []commit{{write: []string{"README.md", "pkg/x.go"}}}},
		{name: "code in an earlier commit of the push", commits: []commit{{write: []string{"pkg/x.go"}}, {write: []string{"README.md"}}}},
		{name: "a code file moved into docs", commits: []commit{{write: []string{"docs/x.go"}, remove: []string{"pkg/x.go"}}}},
		{name: "a docs/web page", commits: []commit{{write: []string{"docs/web/user.md"}}}},
		{name: "a docs/daemon page", commits: []commit{{write: []string{"README.md", "docs/daemon/a.md"}}}},
		{name: "an empty diff", commits: []commit{{}}},
		{name: "before is zero", commits: docs, before: strings.Repeat("0", 40)},
		{name: "before is empty", commits: docs, before: "-"},
		{name: "before is not an id", commits: docs, before: "main"},
		{name: "before cannot be fetched", commits: docs, before: strings.Repeat("1", 40)},
		{name: "a merge group", commits: docs, event: "merge_group"},
		{name: "a schedule run", commits: docs, event: "schedule"},
		{name: "a dispatch", commits: docs, event: "workflow_dispatch"},
		{name: "a pull request", commits: docs, event: "pull_request", docsOnly: true},
		{name: "another branch", commits: docs, ref: "refs/heads/release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			origin, work, clone := filepath.Join(root, "origin.git"), filepath.Join(root, "work"), filepath.Join(root, "clone")
			releaseGit(t, root, "init", "-q", "--bare", "-b", "main", origin)
			releaseGit(t, root, "init", "-q", "-b", "main", work)
			before := docsPushCommit(t, work, []string{"README.md", "docs/a.txt", "docs/web/user.md", "pkg/x.go"}, nil)
			base, head := before, ""
			for _, c := range tc.commits {
				head = docsPushCommit(t, work, c.write, c.remove)
			}
			releaseGit(t, work, "push", "-q", origin, "main")

			event, ref := "push", docsPushMainRef
			if tc.event != "" {
				event = tc.event
			}
			if tc.ref != "" {
				ref = tc.ref
			}
			switch tc.before {
			case "":
			case "-":
				before = ""
			default:
				before = tc.before
			}
			// The runner's checkout holds one commit; a pull request's step
			// reads a base that an earlier step fetched.
			depth, fullTier := []string{"--depth=1"}, "true"
			if event == "pull_request" {
				depth, fullTier = nil, "false"
			}
			releaseGit(t, root, append(append([]string{"clone", "-q"}, depth...), "file://"+origin, clone)...)

			var env []string
			for _, vars := range []map[string]string{wf.Env, preflight.Env, step.Env} {
				for k, v := range vars {
					if strings.Contains(v, "${{") {
						v = ""
					}
					env = append(env, k+"="+v)
				}
			}
			env = append(env,
				"GITHUB_SERVER_URL=https://github.com",
				"CI_FULL_TIER="+fullTier,
				"BASE="+base, "HEAD="+head,
				"EVENT="+event, "REF="+ref,
				"BEFORE="+before, "PUSH_SHA="+head,
				"READ_TOKEN="+docsPushTestToken,
			)
			out, outputs, err := runDocsPushStep(t, clone, step.Run, env)
			require.NoError(t, err, out)

			want, wantOnly := "false", "false"
			if tc.want {
				want = "true"
			}
			if tc.want || tc.docsOnly {
				wantOnly = "true"
			}
			require.Equal(t, want, outputs["docs_push"], out)
			require.Equal(t, wantOnly, outputs["docs_only"], out)

			basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + docsPushTestToken))
			require.NotContains(t, out, docsPushTestToken)
			for line := range strings.Lines(out) {
				if strings.TrimSpace(line) != docsPushMaskPrefix+basic {
					require.NotContains(t, line, basic)
				}
			}
			if tc.want {
				require.Contains(t, out, docsPushMaskPrefix+basic, "the header value is masked")
			}
		})
	}
}

// docsPushJobs are the jobs that run on a documentation-only push to main,
// besides CI Gate itself.
var docsPushJobs = []string{scheduleGuardJobID, "lint", "lint-gates", "signatures"}

func TestCIGateScriptOnADocsPush(t *testing.T) {
	t.Parallel()
	step, checks := loadGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	require.Equal(t, "${{ needs.preflight.outputs.docs_push == 'true' }}", step.Env[docsPushEnv])

	varOf := map[string]string{}
	for _, c := range checks {
		varOf[c.Job] = c.EnvVar
	}
	results := func(job, result string) map[string]string {
		r := map[string]string{}
		for _, v := range varOf {
			r[v] = "skipped"
		}
		for _, j := range docsPushJobs {
			require.Contains(t, varOf, j)
			r[varOf[j]] = "success"
		}
		if job != "" {
			r[varOf[job]] = result
		}
		return r
	}
	run := func(name, docsPush string, res map[string]string, wantPass bool) {
		t.Run(name, func(t *testing.T) {
			runGateScript(t, bash, step, checks, []string{
				fullTierEnv + "=true",
				docsOnlyEnv + "=" + docsPush,
				docsPushEnv + "=" + docsPush,
				draftEnv + "=false",
				nightlyEnv + "=false",
				pullRequestEnv + "=false",
				scheduleEnv + "=false",
				scheduleGuardEnv + "=run",
				"DIFF_EVENT=false",
				"QUEUE=false",
				"GO_SEL=true",
				"IMAGE_SEL=true",
				"INTEGRATION_SEL=true",
			}, res, wantPass)
		})
	}

	run("the docs checks green, the rest skipped", "true", results("", ""), true)
	run("the same skips on another push to main", "false", results("", ""), false)
	for job := range varOf {
		bad := []string{"failure", "cancelled"}
		for _, j := range docsPushJobs {
			if j == job {
				bad = append(bad, "skipped")
			}
		}
		for _, result := range bad {
			run(job+" "+result, "true", results(job, result), false)
		}
	}
}

// Every job CI Gate checks either is a docs check, runs on other events only,
// or skips on a documentation-only push.
func TestDocsPushJobConditions(t *testing.T) {
	wf := loadDocsPushWorkflow(t, ciWorkflowFile)
	_, checks := loadGateStep(t)
	otherEvents := map[string]string{
		"soak":     "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'",
		"gitleaks": "github.event_name == 'pull_request' || github.event_name == 'merge_group'",
	}
	runs := map[string]bool{}
	for _, j := range docsPushJobs {
		runs[j] = true
	}
	for _, c := range checks {
		job, ok := wf.Jobs[c.Job]
		require.True(t, ok, c.Job)
		switch events, other := otherEvents[c.Job]; {
		case runs[c.Job]:
			require.NotContains(t, job.If, "docs_push", "%s runs on every push to main", c.Job)
		case other:
			require.Contains(t, job.If, events, c.Job)
		default:
			require.True(t, strings.Contains(job.If, "&& "+docsPushCondition) || strings.Contains(job.If, docsOnlyCondition),
				"%s does not skip on a documentation-only push: %s", c.Job, job.If)
		}
	}

	// The docs checks skip the steps that no documentation change can affect.
	named := func(name string) func(docsPushStep) bool {
		return func(s docsPushStep) bool { return s.Name == name }
	}
	for _, s := range []docsPushStep{
		docsPushStepOf(t, wf.Jobs["lint"], docsPushStepID("tcache")),
		docsPushStepOf(t, wf.Jobs["lint"], named("Build the toolchain image")),
		docsPushStepOf(t, wf.Jobs["lint-gates"], docsPushStepID("probe")),
	} {
		require.Contains(t, s.If, docsPushCondition, s.Name)
	}
	releasability := docsPushStepOf(t, wf.Jobs["lint-gates"], named("Releasability (private patterns)"))
	require.Equal(t, "${{ !cancelled() }}", releasability.If, "the releasability check runs on every push")
}

// docsPushGlob is a workflow path filter as a regular expression: ** crosses
// directories, * does not.
func docsPushGlob(t *testing.T, glob string) *regexp.Regexp {
	t.Helper()
	require.Regexp(t, `^[A-Za-z0-9._/*-]+$`, glob, "a filter this test cannot read")
	re := regexp.QuoteMeta(glob)
	re = strings.ReplaceAll(re, `\*\*`, `.*`)
	re = strings.ReplaceAll(re, `\*`, `[^/]*`)
	return regexp.MustCompile("^" + re + "$")
}

func TestDocsPushPathsIgnore(t *testing.T) {
	ci := loadDocsPushWorkflow(t, ciWorkflowFile)
	pattern := regexp.MustCompile(ci.Env["DOCS_ONLY_PATTERN"])
	paths := map[string]bool{
		"README.md":                true,
		"docs/a.txt":               true,
		"docs/a/b.png":             true,
		"a/b.md":                   true,
		"pkg/x.go":                 false,
		"pkg/docs/x.go":            false,
		"docs.go":                  false,
		"a.md.go":                  false,
		".github/workflows/ci.yml": false,
	}
	filters := func(t *testing.T, node yaml.Node) map[string]yaml.Node {
		t.Helper()
		if node.Kind != yaml.MappingNode {
			return nil
		}
		var m map[string]yaml.Node
		require.NoError(t, node.Decode(&m))
		return m
	}
	for event, node := range ci.On {
		require.NotContains(t, filters(t, node), "paths-ignore", "CI runs on every %s: CI Gate is a required check", event)
	}
	for _, file := range []string{"signatures.yml", "codeql.yml", "toolchain-image.yml"} {
		t.Run(file, func(t *testing.T) {
			wf := loadDocsPushWorkflow(t, ".github/workflows/"+file)
			require.Contains(t, wf.On, "push")
			for event, node := range wf.On {
				keys := filters(t, node)
				require.NotContains(t, keys, "paths", event)
				if event != "push" {
					require.NotContains(t, keys, "paths-ignore", event)
					continue
				}
				require.Contains(t, keys, "paths-ignore", event)
				list := keys["paths-ignore"]
				var globs []string
				require.NoError(t, list.Decode(&globs))
				for path, want := range paths {
					ignored := false
					for _, g := range globs {
						ignored = ignored || docsPushGlob(t, g).MatchString(path)
					}
					require.Equal(t, want, ignored, "%s: paths-ignore on %s", file, path)
					require.Equal(t, want, pattern.MatchString(path), "DOCS_ONLY_PATTERN on %s", path)
				}
			}
		})
	}
}

func TestReleaseOnPushPublishesNothingForADocsPush(t *testing.T) {
	t.Parallel()
	wf := loadDocsPushWorkflow(t, releaseOnPushWorkflowFile)
	step := docsPushStepOf(t, wf.Jobs["tag"], docsPushStepID("tag"))
	require.Equal(t, "${{ github.event.workflow_run.id }}", step.Env["CI_RUN_ID"])
	require.Equal(t, "${{ github.token }}", step.Env["GH_TOKEN"])
	require.NotContains(t, step.Run, "${{", "values reach the script through env")
	image := loadDocsPushWorkflow(t, ciWorkflowFile).Jobs["integration-image"]
	require.Equal(t, docsPushImageJob, image.Name, "the step finds the job by this name")

	page := func(conclusion string) string {
		return `{"jobs":[{"name":"Lint","conclusion":"success"},{"name":"` + docsPushImageJob + `","conclusion":` + conclusion + `}]}`
	}
	const otherPage = `{"jobs":[{"name":"Lint","conclusion":"success"},{"name":"Integration","conclusion":"success"}]}`
	for _, tc := range []struct {
		name, reply, exit string
		tag               string
		fails             bool
	}{
		{name: "the image job skipped", reply: page(`"skipped"`), exit: "0"},
		{name: "the image job passed", reply: page(`"success"`), exit: "0", tag: "v0.2.1-alpha"},
		{name: "the image job on the second page", reply: otherPage + page(`"success"`), exit: "0", tag: "v0.2.1-alpha"},
		{name: "the image job failed", reply: page(`"failure"`), exit: "0", fails: true},
		{name: "the image job cancelled", reply: page(`"cancelled"`), exit: "0", fails: true},
		{name: "the image job has no conclusion", reply: page(`null`), exit: "0", fails: true},
		{name: "no image job", reply: otherPage, exit: "0", fails: true},
		{name: "an empty reply", exit: "0", fails: true},
		{name: "a reply that is not JSON", reply: "<html>", exit: "0", fails: true},
		{name: "an API error", exit: "1", fails: true},
		{name: "an API error after a skipped page", reply: page(`"skipped"`), exit: "1", fails: true},
		{name: "an API error after a passed page", reply: page(`"success"`), exit: "1", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, sha := releaseHistory(t, map[string][]string{"c1": {"v0.2.0-alpha"}})
			script, err := os.ReadFile(filepath.Join(repoRoot(t), releaseAlphaNextScript))
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(releaseAlphaNextScript)), 0o755))
			require.NoError(t, writeExecutable(filepath.Join(dir, releaseAlphaNextScript), script, 0o700))
			origin := filepath.Join(t.TempDir(), "origin.git")
			releaseGit(t, dir, "init", "-q", "--bare", origin)
			releaseGit(t, dir, "remote", "add", "origin", origin)

			bin := t.TempDir()
			args := filepath.Join(bin, "args")
			stub := "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$STUB_ARGS\"\nprintf '%s' \"$STUB_REPLY\"\nexit \"$STUB_EXIT\"\n"
			require.NoError(t, writeExecutable(filepath.Join(bin, "gh"), []byte(stub), 0o700))
			out, outputs, err := runDocsPushStep(t, dir, step.Run, []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"STUB_ARGS=" + args, "STUB_REPLY=" + tc.reply, "STUB_EXIT=" + tc.exit,
				"HEAD_SHA=" + sha["c2"], "CI_RUN_ID=4242",
				"GH_TOKEN=" + docsPushTestToken, "GITHUB_REPOSITORY=example/repo",
			})
			require.Equal(t, tc.tag, outputs["tag"], out)
			require.Equal(t, tc.tag, releaseGit(t, origin, "tag", "--list"), "the tags pushed")
			if tc.fails {
				var exitErr *exec.ExitError
				require.ErrorAs(t, err, &exitErr, out)
			} else {
				require.NoError(t, err, out)
			}
			call, err := os.ReadFile(args)
			require.NoError(t, err)
			require.Contains(t, string(call), "repos/example/repo/actions/runs/4242/jobs?filter=latest")
			require.Contains(t, string(call), "--paginate")
		})
	}
}
