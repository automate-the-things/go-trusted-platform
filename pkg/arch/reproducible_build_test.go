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
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #3451 (SPEC row reproducible-builds, slice 1): every release binary is a
// function of the commit alone. The Makefile stamps the commit's time in UTC
// and its tag (or, untagged, the commit), never the builder's user, branch or
// clock, and the release targets build with -trimpath and -buildvcs=false,
// which `release-assets.sh check` asserts on the binaries it ships.

// reproReleaseTargets are the Makefile targets scripts/release-assets.sh
// builds the release binaries with.
var reproReleaseTargets = []string{"build", "build-arm64", "build-gatewayd-arm64", "build-no-web"}

// makeVar is the value make gives a Makefile variable in this checkout.
func makeVar(t *testing.T, root, name string) string {
	t.Helper()
	cmd := exec.Command("make", "-s", "--no-print-directory",
		"--eval", `_repro-print-%: ; @echo "$($*)"`, "_repro-print-"+name)
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err, "make cannot print %s", name)
	return strings.TrimRight(string(out), "\n")
}

func TestMakefileBuildDateIsTheCommitTimeInUTC(t *testing.T) {
	root := repoRoot(t)
	git := exec.Command("git", "log", "-1", "--format=%ct")
	git.Dir = root
	out, err := git.Output()
	require.NoError(t, err)
	ct, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	require.NoError(t, err)
	want := time.Unix(ct, 0).UTC().Format(time.RFC3339)

	require.Equal(t, want, makeVar(t, root, "BUILD_DATE"),
		"BUILD_DATE is the commit's time in UTC, so `platformd version` prints it")
	// The clock and the time zone of the builder do not reach it.
	cmd := exec.Command("make", "-s", "--no-print-directory",
		"--eval", `_repro-print-%: ; @echo "$($*)"`, "_repro-print-BUILD_DATE")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TZ=Pacific/Kiritimati")
	out, err = cmd.Output()
	require.NoError(t, err)
	require.Equal(t, want, strings.TrimSpace(string(out)), "BUILD_DATE does not follow the builder's TZ")
}

func TestMakefileStampsNameNoBuilderOrBranch(t *testing.T) {
	root := repoRoot(t)
	ldflags := makeVar(t, root, "LDFLAGS")
	for _, banned := range []string{".BuildUser=", ".GitBranch="} {
		require.NotContains(t, ldflags, banned, "LDFLAGS stamps %s, which is not a function of the commit", banned)
	}
	for _, want := range []string{"pkg/app.BuildDate=", "pkg/app.GitTag=", "pkg/app.GitHash=",
		"pkg/sdn/gateway/commands.BuildDate=", "pkg/sdn/gateway/commands.GitTag=", "pkg/sdn/gateway/commands.GitHash="} {
		require.Contains(t, ldflags, want, "LDFLAGS no longer stamps %s", want)
	}
	tag := makeVar(t, root, "GIT_TAG")
	hash := makeVar(t, root, "GIT_HASH")
	exact := exec.Command("git", "describe", "--tags", "--exact-match")
	exact.Dir = root
	if out, err := exact.Output(); err == nil {
		require.Equal(t, strings.TrimSpace(string(out)), tag, "a tagged commit stamps its tag")
	} else {
		require.Equal(t, hash, tag, "an untagged commit stamps the commit, not the nearest tag and a count")
	}
}

func TestMakefileReleaseTargetsBuildReproducibly(t *testing.T) {
	root := repoRoot(t)
	for _, target := range reproReleaseTargets {
		cmd := exec.Command("make", "-n", target)
		cmd.Dir = root
		out, err := cmd.Output()
		require.NoError(t, err, "make -n %s", target)
		builds := 0
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "go build ") {
				continue
			}
			builds++
			require.Contains(t, line, " -trimpath ", "make %s builds without -trimpath: %s", target, line)
			require.Contains(t, line, " -buildvcs=false ", "make %s builds without -buildvcs=false: %s", target, line)
		}
		require.Positive(t, builds, "make -n %s runs no go build", target)
	}
}

// reproBuild builds a tiny Go program with the given go build flags in a
// module at dir and returns the binary.
func reproBuild(t *testing.T, dir, name string, flags ...string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	args := append([]string{"build"}, flags...)
	cmd := exec.Command("go", append(args, "-o", bin, ".")...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build: %s", out)
	return bin
}

func TestReleaseAssetsCheckRefusesAnUnreproducibleBinary(t *testing.T) {
	root := repoRoot(t)
	const v = "1.2.3-alpha"

	// A module in a git checkout of its own, so a build without
	// -buildvcs=false stamps it.
	mod := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module example.com/repro\n\ngo 1.22\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(mod, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600))
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "m"},
	} {
		git := exec.Command("git", args...)
		git.Dir = mod
		out, err := git.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	good := reproBuild(t, mod, "good", "-trimpath", "-buildvcs=false")
	noTrim := reproBuild(t, mod, "notrim", "-buildvcs=false")
	vcs := reproBuild(t, mod, "vcs", "-trimpath", "-buildvcs=true")

	// A release directory of every named asset, the binaries the good build.
	assemble := func(t *testing.T, swap, with string) string {
		t.Helper()
		dir := t.TempDir()
		for _, name := range releaseAssetNames {
			if strings.HasSuffix(name, ".sha256") {
				continue
			}
			body := []byte("not a binary\n")
			if !strings.HasPrefix(name, "go-trusted-platform-") {
				src := good
				if name == swap {
					src = with
				}
				var err error
				body, err = os.ReadFile(src)
				require.NoError(t, err)
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), body, 0o600))
			sum := sha256.Sum256(body)
			require.NoError(t, os.WriteFile(filepath.Join(dir, name+".sha256"),
				[]byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o600))
		}
		return dir
	}
	check := func(dir string) (string, error) {
		cmd := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "check", v, dir)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := check(assemble(t, "", ""))
	require.NoError(t, err, "a release of -trimpath -buildvcs=false binaries passes: %s", out)

	out, err = check(assemble(t, "gatewayd-"+v+"-linux-arm64", noTrim))
	require.Error(t, err, "a binary built without -trimpath fails the check")
	require.Contains(t, out, "gatewayd-"+v+"-linux-arm64 was built without -trimpath")

	out, err = check(assemble(t, "platformd-"+v+"-linux-amd64", vcs))
	require.Error(t, err, "a binary with a VCS stamp fails the check")
	require.Contains(t, out, "platformd-"+v+"-linux-amd64 carries a VCS stamp")
}
