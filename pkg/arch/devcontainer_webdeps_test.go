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
	cmd.Env = makeEnv()
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "make -n %v %v: %s", targets, vars, out)
	return string(out)
}

// makeEnv is the test's environment without what a parent make passes down
// and without the variables the integration image exports (WEB_SRC,
// WEB_DEPS_FROM_IMAGE): a test run inside an image built for another frontend
// sees the Makefile's defaults unless it passes them.
func makeEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "MAKEFLAGS=") && !strings.HasPrefix(kv, "MAKEOVERRIDES=") && !strings.HasPrefix(kv, "MFLAGS=") && !strings.HasPrefix(kv, "WEB_SRC=") && !strings.HasPrefix(kv, "WEB_DEPS_FROM_IMAGE=") && !strings.HasPrefix(kv, "WEB_IMAGE_DEPS_DIGESTS=") && !strings.HasPrefix(kv, "APT_REFRESH=") {
			env = append(env, kv)
		}
	}
	return env
}

// makeExpand returns a Makefile variable's expanded value, with vars on the
// command line, verbatim (no shell between make and the test).
func makeExpand(t *testing.T, name string, vars ...string) string {
	t.Helper()
	args := []string{"-s", "--no-print-directory", "--eval", "print-var-under-test: ; @:$(info $(" + name + "))", "print-var-under-test", "APT_REFRESH=test"}
	args = append(args, vars...)
	cmd := exec.Command("make", args...)
	cmd.Dir = repoRoot(t)
	cmd.Env = makeEnv()
	out, err := cmd.Output()
	require.NoError(t, err, "make print %s %v", name, vars)
	return strings.TrimSuffix(string(out), "\n")
}

// makeVariable returns a Makefile variable's words, with vars on the command
// line.
func makeVariable(t *testing.T, name string, vars ...string) []string {
	t.Helper()
	return strings.Fields(makeExpand(t, name, vars...))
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
// devcontainer suite docs/test/integration.md documents (make
// web-integration-suite) launches through Playwright's own entry point from
// the suite's directory, and its config starts Next.js without npm.
func TestDocumentedDevcontainerPlaywrightSuiteRunsNoPackageManager(t *testing.T) {
	const cfg = "test/integration/web/playwright.config.ts"
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "test", "integration.md"))
	require.NoError(t, err)
	var documented []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "make web-integration-suite") {
			documented = append(documented, line)
			require.NotRegexp(t, packageManagerCallRe, line, "docs/test/integration.md launches %s through npm or npx", cfg)
			require.Contains(t, line, "`node node_modules/@playwright/test/cli.js test --config playwright.config.ts` from `test/integration/web/`")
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

// TestITBaseInputsNameTheWebDepsInputs: the content tag hashes the selected
// frontend's manifest and lockfile, for each frontend WEB_SRC can select, and
// never the other one's. WEB_SRC is passed explicitly: the image exports its
// own, which the subprocess would otherwise inherit.
func TestITBaseInputsNameTheWebDepsInputs(t *testing.T) {
	for _, tc := range []struct{ src, other string }{{"web", "console"}, {"console", "web"}} {
		inputs := makeVariable(t, "IT_BASE_INPUTS", "WEB_SRC="+tc.src)
		for _, want := range []string{"sdk/javascript/package.json", "sdk/javascript/package-lock.json", "sdk/javascript/tsconfig.json", tc.src + "/package.json", tc.src + "/package-lock.json"} {
			require.Contains(t, inputs, want, "WEB_SRC=%s", tc.src)
		}
		require.NotContains(t, inputs, tc.other+"/package-lock.json", "WEB_SRC=%s", tc.src)
		require.True(t, slices.ContainsFunc(inputs, func(f string) bool { return strings.HasPrefix(f, "sdk/javascript/src/") }),
			"IT_BASE_INPUTS names no SDK source (WEB_SRC=%s)", tc.src)
	}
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

// TestComposeServicesUseTheImageModuleCache: the image's verified module
// cache is /gomodcache and GOPROXY=off, so a service of the image that points
// GOMODCACHE elsewhere, or mounts a volume over a module cache path, builds
// against an empty cache and fails at the first import.
func TestComposeServicesUseTheImageModuleCache(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "docker-compose.yml"))
	require.NoError(t, err)
	var doc struct {
		Services map[string]struct {
			Image       string            `yaml:"image"`
			Volumes     []string          `yaml:"volumes"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal(data, &doc))
	require.Contains(t, doc.Services, "devcontainer")
	for name, svc := range doc.Services {
		if svc.Image != doc.Services["devcontainer"].Image {
			continue
		}
		_, set := svc.Environment["GOMODCACHE"]
		require.False(t, set, "service %s overrides the image's GOMODCACHE", name)
		for _, v := range svc.Volumes {
			parts := strings.Split(v, ":")
			target := v
			if len(parts) > 1 {
				target = parts[1]
			}
			require.NotEqual(t, "/go/pkg/mod", target, "service %s mounts a module cache volume", name)
			require.NotEqual(t, "/gomodcache", target, "service %s hides the image's module cache", name)
		}
	}
	df, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(df), "GOMODCACHE=/gomodcache", "the image no longer sets the cache the compose services rely on")
}

// TestWebShellStartsTheDaemonItBuilt: integration-test-web-shell builds the
// debug daemon to one explicit path and starts that path, whatever PLATFORMD
// defaults to.
func TestWebShellStartsTheDaemonItBuilt(t *testing.T) {
	for _, vars := range [][]string{nil, {"PLATFORMD=bin/other"}} {
		out := makeDryRun(t, []string{"integration-test-web-shell"}, vars...)
		bin := strings.Join(makeVariable(t, "WEB_SHELL_PLATFORMD"), " ")
		require.NotEmpty(t, bin)
		require.Contains(t, out, "make build-debug config PLATFORMD="+bin, vars)
		require.Contains(t, out, "rm -f "+bin, "a binary another build left at %s would be started on a failed build", bin)
		require.Contains(t, out, "/workspace/"+bin+" --config config.yaml", vars)
		require.NotContains(t, out, "../bin/platformd-debug", vars)
	}
}

// TestWebTargetsInTheImageRunNoPackageManager: in the image every web target
// checks the image's trees and runs the package's own entry point; on a host
// each keeps its npm script.
func TestWebTargetsInTheImageRunNoPackageManager(t *testing.T) {
	targets := map[string][2]string{
		"web-test":        {"node node_modules/@playwright/test/cli.js test", "npm run test:e2e"},
		"web-test-ui":     {"node node_modules/@playwright/test/cli.js test --ui", "npm run test:e2e:ui"},
		"web-test-unit":   {"node node_modules/vitest/vitest.mjs run", "npm run test:unit"},
		"web-lint":        {"node node_modules/eslint/bin/eslint.js src", "npm run lint"},
		"web-typecheck":   {"node node_modules/typescript/bin/tsc --noEmit", "npm run typecheck"},
		"web-build-check": {"node node_modules/next/dist/bin/next build --webpack", "npm run build"},
		"web-build":       {"node node_modules/next/dist/bin/next build --webpack", "npm run build"},
		"web-sdk-build":   {"node node_modules/typescript/bin/tsc -p tsconfig.$c.json", "npm run build"},
	}
	for target, want := range targets {
		out := makeDryRun(t, []string{target}, "WEB_DEPS_FROM_IMAGE=1", "WEB_SRC=console")
		require.NotRegexp(t, packageManagerCallRe, out, "%s calls npm or npx, which the image does not have", target)
		require.Contains(t, out, want[0], target)
		require.Contains(t, out, "test -f console/node_modules/next/dist/bin/next", "%s checks the image's tree", target)
		require.Contains(t, out, "sha256sum --quiet --strict -c /usr/local/share/web-deps/inputs.sha256", "%s checks the image's inputs", target)
		if target != "web-sdk-build" {
			require.Contains(t, out, "cd console && "+want[0], target)
		}
		host := makeDryRun(t, []string{target})
		require.Contains(t, host, want[1], "%s on a host", target)
	}
}

// TestImageDepsCheckRefusesChangedInputs runs WEB_IMAGE_DEPS_CHECK in a
// workspace laid out as the image's: it passes on the inputs the image
// recorded and fails once a manifest or lockfile differs.
func TestImageDepsCheckRefusesChangedInputs(t *testing.T) {
	df, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "Dockerfile"))
	require.NoError(t, err)
	require.Contains(t, string(df), `"${WEB_SRC}/package.json" "${WEB_SRC}/package-lock.json"`, "the web-deps stage records the frontend's inputs")
	require.Contains(t, string(df), "COPY --from=web-deps /usr/local/share/web-deps/inputs.sha256 /usr/local/share/web-deps/inputs.sha256",
		"the integration image carries the record outside /workspace")

	for _, src := range []string{"web", "console"} {
		ws := t.TempDir()
		digests := filepath.Join(t.TempDir(), "inputs.sha256")
		inputs := []string{"sdk/javascript/package.json", "sdk/javascript/package-lock.json", src + "/package.json", src + "/package-lock.json"}
		for _, f := range append([]string{"sdk/javascript/node_modules/typescript/bin/tsc", src + "/node_modules/next/dist/bin/next"}, inputs...) {
			require.NoError(t, os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(ws, f), []byte(f+"\n"), 0o644))
		}
		record := exec.Command("sha256sum", inputs...)
		record.Dir = ws
		sums, err := record.Output()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(digests, sums, 0o644))

		check := makeExpand(t, "WEB_IMAGE_DEPS_CHECK", "WEB_SRC="+src, "WEB_IMAGE_DEPS_DIGESTS="+digests)
		run := func() (string, error) {
			cmd := exec.Command("sh", "-c", check)
			cmd.Dir = ws
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		out, err := run()
		require.NoError(t, err, "WEB_SRC=%s: the recorded inputs fail the check: %s", src, out)

		for _, f := range inputs {
			p := filepath.Join(ws, f)
			orig, err := os.ReadFile(p)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, append(orig, "changed\n"...), 0o644))
			out, err = run()
			require.Error(t, err, "WEB_SRC=%s: a changed %s passes the check", src, f)
			require.Contains(t, out, "rebuild the image", f)
			require.NoError(t, os.WriteFile(p, orig, 0o644))
		}
		require.NoError(t, os.Remove(digests))
		_, err = run()
		require.Error(t, err, "WEB_SRC=%s: an image without the record passes the check", src)
	}
}

// TestWebIntegrationSuiteResolvesTheFrontendTree: the devcontainer suite's
// config and specs import @playwright/test relative to test/integration/web,
// so web-integration-suite links that directory's node_modules to the
// frontend's tree before it runs the CLI there, and the config starts Next.js
// in the frontend's directory. The link step runs here against a tree laid
// out like a clean image's, and the package resolves through it.
func TestWebIntegrationSuiteResolvesTheFrontendTree(t *testing.T) {
	const itDir = "test/integration/web"
	for _, src := range []string{"web", "console"} {
		out := makeDryRun(t, []string{"web-integration-suite"}, "WEB_DEPS_FROM_IMAGE=1", "WEB_SRC="+src)
		require.NotRegexp(t, packageManagerCallRe, out)
		require.Contains(t, out, "test -f "+src+"/node_modules/next/dist/bin/next", "web-integration-suite checks the image's tree first")
		require.Contains(t, out, "cd "+itDir+" && WEB_SRC="+src+" node node_modules/@playwright/test/cli.js test --config playwright.config.ts")

		// The link step: the recipe line from its `if` through `fi`.
		var link string
		if i := strings.Index(out, "if [ -L "+itDir+"/node_modules ]"); i >= 0 {
			if j := strings.Index(out[i:], "fi\n"); j >= 0 {
				link = out[i : i+j+2]
			}
		}
		require.Contains(t, link, "ln -sfn ../../../"+src+"/node_modules "+itDir+"/node_modules")
		require.NotEmpty(t, link, "web-integration-suite makes no node_modules link")

		ws := t.TempDir()
		cli := filepath.Join(ws, src, "node_modules", "@playwright", "test", "cli.js")
		require.NoError(t, os.MkdirAll(filepath.Dir(cli), 0o755))
		require.NoError(t, os.WriteFile(cli, nil, 0o644))
		require.NoError(t, os.MkdirAll(filepath.Join(ws, filepath.FromSlash(itDir)), 0o755))
		for range 2 { // the second run finds the link and replaces it
			cmd := exec.Command("sh", "-c", link)
			cmd.Dir = ws
			b, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", b)
			_, err = os.Stat(filepath.Join(ws, filepath.FromSlash(itDir), "node_modules", "@playwright", "test", "cli.js"))
			require.NoError(t, err, "WEB_SRC=%s: @playwright/test does not resolve from %s", src, itDir)
		}
	}

	data, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(itDir), "playwright.config.ts"))
	require.NoError(t, err)
	cfg := string(data)
	require.Contains(t, cfg, "cwd: frontendDir,", "the web server starts wherever Playwright was launched")
	require.Contains(t, cfg, "path.resolve(integrationTestDir, '..', '..', '..', process.env.WEB_SRC || 'web')")
	ignore, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(itDir), ".gitignore"))
	require.NoError(t, err)
	require.Contains(t, strings.Split(string(ignore), "\n"), "node_modules", "the link would be committed")
}

// TestCIGateExcusesTheImageOnItsOwnSelection runs CI Gate's verify step: on
// an SDK-only ci:full pull request (integration_paths false, it_inputs true)
// a skipped integration-image fails the gate while a skipped integration leg
// passes; with nothing selecting the image both skips pass. IMAGE_SEL is
// the integration-image job's own selection clause.
func TestCIGateExcusesTheImageOnItsOwnSelection(t *testing.T) {
	const imageSel = "needs.preflight.outputs.integration_paths != 'false' || " + itScanExpr + " || " + itInputsExpr
	steps := gateStepNodes(t)
	require.GreaterOrEqual(t, len(steps), 2, "ci-gate has fewer than two steps")
	gateEnv := mappingValue(steps[1], "env")
	require.NotNil(t, gateEnv, "the gate's check step has no env")
	sel := mappingValue(gateEnv, "IMAGE_SEL")
	require.NotNil(t, sel, "the gate reads no IMAGE_SEL")
	require.Equal(t, "${{ "+imageSel+" }}", sel.Value)
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	idx := slices.IndexFunc(wf.Jobs, func(j ciJob) bool { return j.ID == "integration-image" })
	require.NotEqual(t, -1, idx, "ci.yml has no integration-image job")
	require.Contains(t, wf.Jobs[idx].If, "("+imageSel+")", "IMAGE_SEL drifted from the integration-image job's if:")

	step, checks := loadGateStep(t)
	envOf := func(job string) string {
		i := slices.IndexFunc(checks, func(c ciGateCheck) bool { return c.Job == job })
		require.GreaterOrEqual(t, i, 0, "the gate checks no %s", job)
		return checks[i].EnvVar
	}
	imageVar, legVar := envOf("integration-image"), envOf("integration")
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)

	cases := []struct {
		name     string
		imageSel string
		results  map[string]string
		wantPass bool
	}{
		{"an SDK-only PR whose image skipped", "true", map[string]string{imageVar: "skipped", legVar: "skipped"}, false},
		{"an SDK-only PR whose image built and legs skipped", "true", map[string]string{legVar: "skipped"}, true},
		{"a PR selecting neither, both skipped", "false", map[string]string{imageVar: "skipped", legVar: "skipped"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=true",
				docsOnlyEnv + "=false",
				draftEnv + "=false",
				nightlyEnv + "=false",
				scheduleEnv + "=false",
				pullRequestEnv + "=true",
				"INTEGRATION_SEL=false",
				"IMAGE_SEL=" + tc.imageSel,
			}
			runGateScript(t, bash, step, checks, env, tc.results, tc.wantPass)
		})
	}
}
