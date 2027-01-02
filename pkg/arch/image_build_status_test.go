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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// imageBuildStandIn records its arguments in $STAND_IN_LOG, one call a line,
// and fails the calls whose arguments contain $STAND_IN_FAIL.
const imageBuildStandIn = `#!/bin/sh
echo "$*" >> "$STAND_IN_LOG"
if [ -n "$STAND_IN_FAIL" ]; then
	case "$*" in *"$STAND_IN_FAIL"*) exit 7 ;; esac
fi
exit 0
`

// runImageTarget runs one Makefile target with tool (docker, or the make a
// recipe calls by name) replaced by imageBuildStandIn, and returns the calls
// the stand-in got, make's output and make's error.
func runImageTarget(t *testing.T, target, tool, fail string) (calls, out string, err error) {
	t.Helper()
	makeBin, err := exec.LookPath("make")
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, writeExecutable(filepath.Join(dir, tool), []byte(imageBuildStandIn), 0o755))
	log := filepath.Join(dir, "calls.log")

	cmd := exec.Command(makeBin, "--no-print-directory", target, "APT_REFRESH=test")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(makeEnv(),
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"DOCKER_BUILDER_BASE=alpine",
		"STAND_IN_LOG="+log,
		"STAND_IN_FAIL="+fail)
	output, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(log)
	require.NoError(t, err, "make %s never called %s: %s", target, tool, output)
	return string(data), string(output), runErr
}

// TestImageTargetsFailWithTheirBuild: a target that builds or pushes an image
// and then prints how long that took still fails when any one of its builds
// fails.
func TestImageTargetsFailWithTheirBuild(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	for _, tc := range []struct {
		target, tool string
		builds       []string
	}{
		{"docker-builder-load", "docker", []string{
			"-builder-debian:amd64", "-builder-debian:arm64",
			"-builder-alpine:amd64", "-builder-alpine:arm64",
		}},
		{"docker-builder-load-alpine", "docker", []string{"-builder-alpine:amd64", "-builder-alpine:arm64"}},
		{"docker-builder-load-debian", "docker", []string{"-builder-debian:amd64", "-builder-debian:arm64"}},
		{"docker-builder-push", "docker", []string{"-builder-alpine:latest", "-builder-debian:latest"}},
		{"docker-platform-load", "make", []string{"-j20"}},
	} {
		t.Run(tc.target, func(t *testing.T) {
			calls, out, err := runImageTarget(t, tc.target, tc.tool, "")
			require.NoError(t, err, "every build passes: %s", out)
			for _, build := range tc.builds {
				require.Contains(t, calls, build)
			}
			for _, build := range tc.builds {
				reached, failedOut, failedErr := runImageTarget(t, tc.target, tc.tool, build)
				require.Contains(t, reached, build)
				require.Error(t, failedErr, "make %s passed although the build of %s failed: %s", tc.target, build, failedOut)
			}
		})
	}
}

// TestWebserviceSuiteBuildsTheImageItRuns: the suite's prerequisite builds the
// one image its `docker run` names, so a host that cannot build the other
// base or architecture still runs it.
func TestWebserviceSuiteBuildsTheImageItRuns(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	recipe := makeDryRun(t, []string{"integration-test-webservice"}, "DOCKER_BUILDER_BASE=alpine")
	build, run, found := strings.Cut(recipe, "docker run ")
	require.True(t, found, recipe)
	require.Contains(t, build, "-t trusted-platform-builder-alpine:amd64")
	require.Contains(t, run, "trusted-platform-builder-alpine:amd64")
	require.NotContains(t, build, ":arm64")
	require.NotContains(t, build, "-builder-debian:")
}
