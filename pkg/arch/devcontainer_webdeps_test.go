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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The integration image has no npm (#3089): the Dockerfile's web-deps stage
// installs the web console's and the SDK's node_modules from the lockfiles
// and compiles the SDK, and every devcontainer launch reaches those trees
// without a package manager. These checks hold the Makefile, the compose
// file, the entrypoint, the Playwright configurations and .dockerignore to
// that.

// packageManagerCallRe matches a call of npm or npx, not the word in prose.
var packageManagerCallRe = regexp.MustCompile(`\bnpm (install|ci|run|exec)\b|\bnpx\b`)

// makeDryRun prints the recipes `make -n` would run for targets, with vars
// on the command line, at the repository root. The variables a parent make
// passes down are dropped. APT_REFRESH is fixed: make expands $(shell ...)
// under -n, and its default looks up the Debian index over the network.
func makeDryRun(t *testing.T, targets []string, vars ...string) string {
	t.Helper()
	args := append([]string{"-n", "--no-print-directory"}, targets...)
	args = append(args, "APT_REFRESH=test")
	args = append(args, vars...)
	cmd := exec.Command("make", args...)
	cmd.Dir = repoRoot(t)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "MAKEFLAGS=") && !strings.HasPrefix(kv, "MAKEOVERRIDES=") && !strings.HasPrefix(kv, "MFLAGS=") && !strings.HasPrefix(kv, "WEB_SRC=") && !strings.HasPrefix(kv, "WEB_DEPS_FROM_IMAGE=") && !strings.HasPrefix(kv, "APT_REFRESH=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "make -n %v %v: %s", targets, vars, out)
	return string(out)
}

// makeVariable prints a Makefile variable's value.
func makeVariable(t *testing.T, name string) []string {
	t.Helper()
	cmd := exec.Command("make", "-s", "--no-print-directory", "--eval", "print-var-under-test: ; @echo $("+name+")", "print-var-under-test")
	cmd.Dir = repoRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "make print %s", name)
	return strings.Fields(string(out))
}

func TestInteractiveWebShellRunsNoPackageManager(t *testing.T) {
	out := makeDryRun(t, []string{"integration-test-web-shell"})
	require.NotRegexp(t, packageManagerCallRe, out, "integration-test-web-shell calls npm or npx, which the image does not have")
	require.Contains(t, out, "/usr/local/bin/entrypoint.sh web-setup", "the web shell builds the mounted SDK with the entrypoint's web-setup")
	require.Contains(t, out, "node node_modules/next/dist/bin/next dev", "the printed dev command runs Next.js's own entry point")
	require.Contains(t, out, "node node_modules/@playwright/test/cli.js test", "the printed test command runs Playwright's own entry point")
}

func TestPlaywrightConfigsStartNextWithoutNpm(t *testing.T) {
	for _, rel := range []string{"web/playwright.config.ts", "web/playwright.integration.config.ts", "test/integration/web/playwright.config.ts"} {
		data, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
		require.NoError(t, err)
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "command:") {
				require.NotRegexp(t, packageManagerCallRe, line, "%s starts its web server through npm", rel)
				require.Contains(t, line, "node node_modules/next/dist/bin/next dev", "%s: %s", rel, line)
			}
		}
	}
}

// TestDocumentedDevcontainerPlaywrightSuiteRunsNoPackageManager: the
// devcontainer suite docs/test/integration.md documents launches through
// Playwright's own entry point, and its config starts Next.js without npm.
func TestDocumentedDevcontainerPlaywrightSuiteRunsNoPackageManager(t *testing.T) {
	const cfg = "test/integration/web/playwright.config.ts"
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "test", "integration.md"))
	require.NoError(t, err)
	var documented []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, cfg) {
			documented = append(documented, line)
			require.NotRegexp(t, packageManagerCallRe, line, "docs/test/integration.md launches %s through npm or npx", cfg)
			require.Contains(t, line, "node node_modules/@playwright/test/cli.js test --config ../"+cfg)
		}
	}
	require.NotEmpty(t, documented, "docs/test/integration.md no longer documents %s", cfg)
	src, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(cfg)))
	require.NoError(t, err)
	require.NotRegexp(t, packageManagerCallRe, string(src), "%s names npm or npx", cfg)
}

// TestWebE2EInTheImageRunsNoPackageManager: with WEB_DEPS_FROM_IMAGE=1 (the
// integration image's environment) web-e2e, its web-deps prerequisite and the
// embed build use the image's trees and node; a host run keeps npm ci.
func TestWebE2EInTheImageRunsNoPackageManager(t *testing.T) {
	for _, vars := range [][]string{{"WEB_DEPS_FROM_IMAGE=1"}, {"WEB_DEPS_FROM_IMAGE=1", "WEB_E2E_BUILD=0"}} {
		out := makeDryRun(t, []string{"web-e2e"}, vars...)
		require.NotRegexp(t, packageManagerCallRe, out, "web-e2e %v calls npm or npx, which the image does not have", vars)
		require.Contains(t, out, "node node_modules/typescript/bin/tsc -p tsconfig.$c.json", "web-deps %v builds the SDK with its own tsc", vars)
		require.Contains(t, out, "test -f web/node_modules/next/dist/bin/next", "web-deps %v checks the image's tree", vars)
		require.Contains(t, out, "node node_modules/@playwright/test/cli.js test", vars)
	}
	out := makeDryRun(t, []string{"web-e2e"}, "WEB_DEPS_FROM_IMAGE=1")
	require.Contains(t, out, "cd web && node node_modules/next/dist/bin/next build --webpack", "the embed build runs Next.js's own entry point")

	host := makeDryRun(t, []string{"web-e2e"}, "WEB_E2E_BUILD=0")
	require.Contains(t, host, "cd sdk/javascript && npm ci && npm run build", "a host run installs the SDK from its lockfile")
	require.Contains(t, host, "cd web && npm ci", "a host run installs the console from its lockfile")
}

// TestInteractiveComposeTargetsNameTheDevcontainerFile: the directory holds
// compose.yaml too, which docker compose picks by default and which has no
// devcontainer service, so every interactive target names docker-compose.yml.
func TestInteractiveComposeTargetsNameTheDevcontainerFile(t *testing.T) {
	require.Equal(t, []string{"build/docker/devcontainer/docker-compose.yml"}, makeVariable(t, "DEVCONTAINER_DEV_COMPOSE"))
	for _, target := range []string{"devcontainer-compose-up", "devcontainer-compose-down", "devcontainer-compose-logs", "integration-test-web-shell"} {
		out := makeDryRun(t, []string{target}, "WEB_SRC=console")
		calls := 0
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "docker compose") {
				calls++
				require.Contains(t, line, "WEB_SRC=console docker compose -f build/docker/devcontainer/docker-compose.yml ", "%s: %s", target, line)
			}
		}
		require.NotZero(t, calls, "%s runs no docker compose", target)
	}
	require.Contains(t, makeDryRun(t, []string{"integration-test-web-shell"}, "WEB_SRC=console"),
		"cd /workspace/console && node node_modules/next/dist/bin/next dev", "the printed commands use the selected frontend")
}

// TestITImageTagNamesTheFrontend: WEB_SRC selects the lockfile the image
// installs, so the integration image's content tag changes with it alone.
func TestITImageTagNamesTheFrontend(t *testing.T) {
	tag := func(webSrc string) string {
		cmd := exec.Command("make", "-s", "--no-print-directory", "it-image", "APT_REFRESH=test", "WEB_SRC="+webSrc)
		cmd.Dir = repoRoot(t)
		out, err := cmd.Output()
		require.NoError(t, err, "make it-image WEB_SRC=%s", webSrc)
		return strings.TrimSpace(string(out))
	}
	web := tag("web")
	require.NotEmpty(t, web)
	require.Equal(t, web, tag("web"), "the tag is not stable")
	require.NotEqual(t, web, tag("console"), "two frontends get the same integration image tag")
}

// TestRuntimeUsesTheFrontendTheImageWasBuiltFor: the image carries WEB_SRC,
// and the entrypoint's setup and startup and the compose volume use the
// selected frontend's path.
func TestRuntimeUsesTheFrontendTheImageWasBuiltFor(t *testing.T) {
	root := repoRoot(t)
	df, err := os.ReadFile(filepath.Join(root, "build", "docker", "devcontainer", "Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(df), "ENV WEB_SRC=${WEB_SRC} WEB_DEPS_FROM_IMAGE=1")

	ep, err := os.ReadFile(filepath.Join(root, "build", "docker", "devcontainer", "entrypoint.sh"))
	require.NoError(t, err)
	src := string(ep)
	require.Contains(t, src, `WEB_DIR="/workspace/${WEB_SRC:-web}"`)
	require.NotContains(t, src, "/workspace/web", "the entrypoint hardcodes the web frontend")
	for _, fn := range []string{"setup_web", "start_web_dev"} {
		_, body, found := strings.Cut(src, "\n"+fn+"() {")
		require.True(t, found, "the entrypoint has no %s", fn)
		body, _, _ = strings.Cut(body, "\n}\n")
		require.Contains(t, body, `cd "${WEB_DIR}"`, fn)
	}
}

func TestInteractiveShellsMountTheImageDependencies(t *testing.T) {
	for _, target := range []string{"devcontainer-shell", "devcontainer-shell-full"} {
		out := makeDryRun(t, []string{target})
		require.Contains(t, out, "-v /workspace/web/node_modules", target)
		require.Contains(t, out, "-v /workspace/sdk/javascript/node_modules", target)
	}
}

func TestComposeDevcontainerMountsBothDependencyTrees(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "docker-compose.yml"))
	require.NoError(t, err)
	var doc struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal(data, &doc))
	svc, ok := doc.Services["devcontainer"]
	require.True(t, ok, "docker-compose.yml has no devcontainer service")
	// Anonymous volumes (no source), which Docker fills from the image: a
	// named volume keeps the trees of the image it was first filled from.
	require.Contains(t, svc.Volumes, "/workspace/${WEB_SRC:-web}/node_modules", "the volume follows the frontend the image was built for")
	require.Contains(t, svc.Volumes, "/workspace/sdk/javascript/node_modules")
	require.Contains(t, makeDryRun(t, []string{"devcontainer-compose-up"}), "--renew-anon-volumes",
		"compose up reuses the last container's anonymous volumes unless it renews them")
}

func TestEntrypointBuildsTheMountedSDKBeforeNext(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "entrypoint.sh"))
	require.NoError(t, err)
	src := string(data)
	require.NotRegexp(t, packageManagerCallRe, src, "the entrypoint calls npm or npx")
	_, setup, found := strings.Cut(src, "\nsetup_web() {")
	require.True(t, found, "the entrypoint has no setup_web")
	setup, _, found = strings.Cut(setup, "\n}\n")
	require.True(t, found, "setup_web has no closing brace")
	require.Contains(t, setup, "build_sdk", "setup_web (which start_web_dev runs first) builds the mounted SDK")
	require.Contains(t, src, "node node_modules/typescript/bin/tsc -p \"tsconfig.${c}.json\"")
}

func TestPublicHTMLBuildChecksTheImageInputs(t *testing.T) {
	out := makeDryRun(t, []string{"build-public-html"}, "WEB_SRC=console")
	build := strings.Index(out, "docker build")
	run := strings.Index(out, "docker run")
	require.GreaterOrEqual(t, build, 0, "build-public-html does not build the devcontainer first")
	require.Greater(t, run, build, "the devcontainer build runs before the public HTML build")
	require.Contains(t, out[build:run], "--build-arg WEB_SRC=console", "the image installs the selected frontend's lockfile")
	require.Contains(t, out[run:], "-v /workspace/console/node_modules", "the selected frontend's dependencies are mounted at its path")
	require.NotContains(t, out[run:], "-v /workspace/web/node_modules")
	require.Contains(t, out[run:], "cd /workspace/console && node node_modules/next/dist/bin/next build")
}

func TestDockerignoreKeepsTheSDKDistOutOfTheContext(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".dockerignore"))
	require.NoError(t, err)
	require.Contains(t, strings.Split(string(data), "\n"), "sdk/javascript/dist/",
		"a local SDK build would overwrite the one the web-deps stage compiles")
}

func TestITBaseInputsNameTheWebDepsInputs(t *testing.T) {
	inputs := makeVariable(t, "IT_BASE_INPUTS")
	for _, want := range []string{"sdk/javascript/package.json", "sdk/javascript/package-lock.json", "sdk/javascript/tsconfig.json", "web/package.json", "web/package-lock.json"} {
		require.Contains(t, inputs, want)
	}
	require.True(t, slices.ContainsFunc(inputs, func(f string) bool { return strings.HasPrefix(f, "sdk/javascript/src/") }),
		"IT_BASE_INPUTS names no SDK source")
}

// TestSDKOnlyDiffBuildsTheIntegrationImage: the Dockerfile's web-deps stage
// compiles sdk/javascript, so a ci:full pull request that changes only SDK
// sources builds the integration image, though INTEGRATION_PATTERN misses
// it: preflight's it_inputs keeps the job's paths clause true.
func TestSDKOnlyDiffBuildsTheIntegrationImage(t *testing.T) {
	const rel = ".github/workflows/ci.yml"
	wf := loadCIWorkflow(t, repoRoot(t), rel)
	var patterns struct {
		Integration string `yaml:"INTEGRATION_PATTERN"`
		ITInputs    string `yaml:"IT_INPUTS_PATTERN"`
	}
	env := mappingValue(wf.Doc, "env")
	require.NotNil(t, env, "%s has no workflow env", rel)
	require.NoError(t, env.Decode(&patterns))
	require.NotEmpty(t, patterns.Integration)
	require.NotEmpty(t, patterns.ITInputs)

	sdkOnly := []string{"sdk/javascript/src/index.ts", "sdk/javascript/tsconfig.json"}
	integration := regexp.MustCompile(patterns.Integration)
	itInputs := regexp.MustCompile(patterns.ITInputs)
	for _, f := range sdkOnly {
		require.False(t, integration.MatchString(f), "%s now hits INTEGRATION_PATTERN; this check no longer proves it_inputs", f)
		require.True(t, itInputs.MatchString(f), "IT_INPUTS_PATTERN misses %s, which the web-deps stage compiles", f)
	}

	idx := slices.IndexFunc(wf.Jobs, func(j ciJob) bool { return j.ID == "integration-image" })
	require.NotEqual(t, -1, idx, "%s has no integration-image job", rel)
	require.Contains(t, wf.Jobs[idx].If,
		"(needs.preflight.outputs.integration_paths != 'false' || "+itScanExpr+" || "+itInputsExpr+")",
		"integration-image skips a ci:full pull request whose diff hits only IT_INPUTS_PATTERN")
}
