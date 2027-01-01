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
)

// composeSuiteDockerStub writes its calls to $COMPOSE_STUB_LOG and ends the
// suite (docker exec) and the teardown (docker compose ... down) with the
// status the test asks for.
const composeSuiteDockerStub = `#!/bin/bash
echo "$*" >> "$COMPOSE_STUB_LOG"
case "$*" in
  "exec "*) exit "$SUITE_STATUS" ;;
  "compose "*" down "*) exit "$DOWN_STATUS" ;;
esac
`

// TestComposeSuiteTakesItsEnvironmentDown runs integration-test-compose-full
// with a docker stub. The containers are privileged and hold the published
// ports, so they are removed after a failed suite as well, and neither failure
// is lost.
func TestComposeSuiteTakesItsEnvironmentDown(t *testing.T) {
	t.Parallel()
	makeBin, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make is not installed")
	}
	for _, tc := range []struct {
		name, suite, down string
		wantPass          bool
	}{
		{"both pass", "0", "0", true},
		{"the suite fails", "1", "0", false},
		{"the teardown fails", "0", "1", false},
		{"both fail", "1", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			require.NoError(t, writeExecutable(filepath.Join(dir, "docker"), []byte(composeSuiteDockerStub), 0o755))
			// -o: the image and the environment count as made already.
			cmd := exec.Command(makeBin, "--no-print-directory", "-o", "devcontainer-compose-up", "integration-test-compose-full", "APT_REFRESH=test")
			cmd.Dir = repoRoot(t)
			cmd.Env = append(makeEnv(),
				"PATH="+dir+":"+os.Getenv("PATH"),
				"COMPOSE_STUB_LOG="+log,
				"SUITE_STATUS="+tc.suite,
				"DOWN_STATUS="+tc.down,
			)
			out, err := cmd.CombinedOutput()
			if tc.wantPass {
				require.NoError(t, err, "%s", out)
			} else {
				require.Error(t, err, "%s", out)
			}
			calls, err := os.ReadFile(log)
			require.NoError(t, err)
			require.Regexp(t, `(?m)^exec .*/test/integration/sdn/`, string(calls))
			require.Regexp(t, `(?m)^compose -f build/docker/devcontainer/docker-compose\.yml down -v$`, string(calls))
		})
	}
}

var (
	makefileDockerfile = regexp.MustCompile(`-f (build/docker/\S*Dockerfile\S*)`)
	makefileReference  = regexp.MustCompile(`\$\((\w+)\)`)
	bareBuilderImage   = regexp.MustCompile(`^(\$\(APPNAME\)|trusted-platform)-builder$`)
)

// TestMakefileDockerTargetsNameWhatExists: every Dockerfile the Makefile
// builds is in the tree, and no `docker run` names the builder image without
// its variant and architecture, a tag no target builds.
func TestMakefileDockerTargetsNameWhatExists(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "Makefile"))
	require.NoError(t, err)
	matches := makefileDockerfile.FindAllStringSubmatch(string(data), -1)
	require.NotEmpty(t, matches)
	for _, m := range matches {
		file := makefileReference.ReplaceAllStringFunc(m[1], func(ref string) string {
			return makeExpand(t, makefileReference.FindStringSubmatch(ref)[1])
		})
		require.FileExists(t, filepath.Join(root, file), "the Makefile builds %s", m[1])
	}
	for _, command := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
		if !strings.Contains(command, "docker run ") {
			continue
		}
		for _, word := range strings.Fields(command) {
			require.NotRegexp(t, bareBuilderImage, word, "no target builds the image of: %s", command)
		}
	}
}
