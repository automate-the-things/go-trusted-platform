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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// These checks hold the devcontainer's Makefile targets, compose file and CI
// Gate selection of the integration image to one another.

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

// makeEnv is the test's environment without what a parent make passes down:
// a test run under make sees the Makefile's defaults unless it passes them.
func makeEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "MAKEFLAGS=") && !strings.HasPrefix(kv, "MAKEOVERRIDES=") && !strings.HasPrefix(kv, "MFLAGS=") && !strings.HasPrefix(kv, "APT_REFRESH=") {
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

// TestInteractiveComposeTargetsNameTheDevcontainerFile: the directory holds
// compose.yaml too, which docker compose picks by default and which has no
// devcontainer service, so every interactive target names docker-compose.yml.
func TestInteractiveComposeTargetsNameTheDevcontainerFile(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{"build/docker/devcontainer/docker-compose.yml"}, makeVariable(t, "DEVCONTAINER_DEV_COMPOSE"))
	for _, target := range []string{"devcontainer-compose-up", "devcontainer-compose-down", "devcontainer-compose-logs"} {
		out := makeDryRun(t, []string{target})
		calls := 0
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "docker compose") {
				calls++
				require.Contains(t, line, "docker compose -f build/docker/devcontainer/docker-compose.yml ", "%s: %s", target, line)
			}
		}
		require.NotZero(t, calls, "%s runs no docker compose", target)
	}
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

// TestCIGateExcusesTheImageOnItsOwnSelection runs CI Gate's verify step: on
// an SDK-only ci:full pull request (integration_paths false, it_inputs true)
// a skipped integration-image fails the gate while a skipped integration leg
// passes; with nothing selecting the image both skips pass. IMAGE_SEL is
// the integration-image job's own selection clause.
func TestCIGateExcusesTheImageOnItsOwnSelection(t *testing.T) {
	t.Parallel()
	// The image job's if: has a tier clause (any event but a PR, a ci:full PR,
	// or a PR whose it_scan is true) and a paths clause; IMAGE_SEL is both.
	const tierSel = "github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'ci:full') || " + itScanExpr
	const pathsSel = "needs.preflight.outputs.integration_paths != 'false' || " + itScanExpr + " || " + itInputsExpr
	steps := gateStepNodes(t)
	require.GreaterOrEqual(t, len(steps), 2, "ci-gate has fewer than two steps")
	gateEnv := mappingValue(steps[1], "env")
	require.NotNil(t, gateEnv, "the gate's check step has no env")
	sel := mappingValue(gateEnv, "IMAGE_SEL")
	require.NotNil(t, sel, "the gate reads no IMAGE_SEL")
	require.Equal(t, "${{ ("+tierSel+") && ("+pathsSel+") }}", sel.Value)
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	idx := slices.IndexFunc(wf.Jobs, func(j ciJob) bool { return j.ID == "integration-image" })
	require.NotEqual(t, -1, idx, "ci.yml has no integration-image job")
	require.True(t, strings.HasPrefix(wf.Jobs[idx].If, "${{ ("+tierSel+")"), "IMAGE_SEL's tier clause drifted from the integration-image job's if:")
	require.Contains(t, wf.Jobs[idx].If, "("+pathsSel+")", "IMAGE_SEL's paths clause drifted from the integration-image job's if:")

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
		fullTier string
		imageSel string
		results  map[string]string
		wantPass bool
	}{
		{"an SDK-only PR whose image skipped", "true", "true", map[string]string{imageVar: "skipped", legVar: "skipped"}, false},
		{"an SDK-only PR whose image built and legs skipped", "true", "true", map[string]string{legVar: "skipped"}, true},
		{"a PR selecting neither, both skipped", "true", "false", map[string]string{imageVar: "skipped", legVar: "skipped"}, true},
		// #3080 (codex finding 1): a PR without ci:full whose it_scan selects
		// the image cannot pass with the image skipped.
		{"a PR without ci:full selecting the image, image skipped", "false", "true", map[string]string{imageVar: "skipped", legVar: "skipped"}, false},
		{"a PR without ci:full selecting the image, image built", "false", "true", map[string]string{legVar: "skipped"}, true},
		{"a PR without ci:full selecting nothing, both skipped", "false", "false", map[string]string{imageVar: "skipped", legVar: "skipped"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=" + tc.fullTier,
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

// devcontainerFile reads a file of build/docker/devcontainer.
func devcontainerFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", name))
	require.NoError(t, err)
	return string(data)
}

// TestComposeKVMIsOptional: Docker refuses to create a container whose mapped
// device the host lacks, so neither KVM user maps /dev/kvm; both are
// privileged, which exposes the host's /dev/kvm when it exists.
func TestComposeKVMIsOptional(t *testing.T) {
	var doc struct {
		Services map[string]struct {
			Privileged bool     `yaml:"privileged"`
			Devices    []string `yaml:"devices"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(devcontainerFile(t, "docker-compose.yml")), &doc))
	for name, svc := range doc.Services {
		for _, d := range svc.Devices {
			require.NotContains(t, d, "/dev/kvm", "%s fails to start on a host without KVM", name)
		}
	}
	for _, name := range []string{"devcontainer", "qemu"} {
		svc, ok := doc.Services[name]
		require.True(t, ok, "docker-compose.yml has no %s service", name)
		require.True(t, svc.Privileged, "%s does not see the host's /dev/kvm", name)
	}
}
