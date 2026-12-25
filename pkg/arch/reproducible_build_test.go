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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	// off: `make test-fips` exports a module version, and a release binary has none.
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOFIPS140=off")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build: %s", out)
	return bin
}

// reproBinaries are three builds of one main package in a git checkout of
// its own: good with -trimpath -buildvcs=false, noTrim without -trimpath and
// vcs with a VCS stamp.
type reproBinaries struct{ good, noTrim, vcs string }

func buildReproBinaries(t *testing.T) reproBinaries {
	t.Helper()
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
	return reproBinaries{
		good:   reproBuild(t, mod, "good", "-trimpath", "-buildvcs=false"),
		noTrim: reproBuild(t, mod, "notrim", "-buildvcs=false"),
		vcs:    reproBuild(t, mod, "vcs", "-trimpath", "-buildvcs=true"),
	}
}

// reproServerAsset is the name of the server archive of release v.
func reproServerAsset(v string) string {
	return "go-trusted-platform-server-" + v + "-linux-amd64.tar.gz"
}

// reproServerArchive is a gzip tar of the server of release v as build
// writes it: <server name>/ with bin/ holding the given members, config.yaml
// and start.sh.
func reproServerArchive(t *testing.T, v string, bin map[string][]byte) []byte {
	t.Helper()
	top := "go-trusted-platform-server-" + v + "/"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dir := func(name string) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755}))
	}
	file := func(name string, mode int64, body []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(body))}))
		_, err := tw.Write(body)
		require.NoError(t, err)
	}
	dir(top)
	dir(top + "bin/")
	members := make([]string, 0, len(bin))
	for m := range bin {
		members = append(members, m)
	}
	sort.Strings(members)
	for _, m := range members {
		file(top+"bin/"+m, 0o755, bin[m])
	}
	file(top+"config.yaml", 0o644, []byte("tpm:\n  simulator: true\n"))
	file(top+"start.sh", 0o755, []byte("#!/bin/sh\nexec bin/platformd serve\n"))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// reproRelease is a release directory of every named asset of version
// 1.2.3-alpha with its checksum: each bare binary is the file bins names
// for it, else good; the server archive is server; the SDK is text.
func reproRelease(t *testing.T, good string, bins map[string]string, server []byte) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range releaseAssetNames {
		if strings.HasSuffix(name, ".sha256") {
			continue
		}
		body := []byte("not a binary\n")
		switch {
		case strings.HasSuffix(name, "-linux-amd64.tar.gz"):
			body = server
		case !strings.HasPrefix(name, "go-trusted-platform-"):
			src := good
			if with, ok := bins[name]; ok {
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

// reproCheck runs release-assets.sh check on dir with TMPDIR tmp.
func reproCheck(t *testing.T, v, dir, tmp string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "check", v, dir)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

func TestReleaseAssetsCheckRefusesAnUnreproducibleBinary(t *testing.T) {
	const v = "1.2.3-alpha"
	b := buildReproBinaries(t)
	server := reproServerArchive(t, v, map[string][]byte{
		"platformd":   readFile(t, b.good),
		"platformctl": readFile(t, b.good),
	})
	check := func(dir string) (string, error) { return reproCheck(t, v, dir, t.TempDir()) }

	out, err := check(reproRelease(t, b.good, nil, server))
	require.NoError(t, err, "a release of -trimpath -buildvcs=false binaries passes: %s", out)

	out, err = check(reproRelease(t, b.good, map[string]string{"gatewayd-" + v + "-linux-arm64": b.noTrim}, server))
	require.Error(t, err, "a binary built without -trimpath fails the check")
	require.Contains(t, out, "gatewayd-"+v+"-linux-arm64 was built without -trimpath")

	out, err = check(reproRelease(t, b.good, map[string]string{"platformd-" + v + "-linux-amd64": b.vcs}, server))
	require.Error(t, err, "a binary with a VCS stamp fails the check")
	require.Contains(t, out, "platformd-"+v+"-linux-amd64 carries a VCS stamp")
}

func TestReleaseAssetsCheckReadsTheServerArchive(t *testing.T) {
	const v = "1.2.3-alpha"
	asset := reproServerAsset(v)
	b := buildReproBinaries(t)
	good, noTrim, vcs := readFile(t, b.good), readFile(t, b.noTrim), readFile(t, b.vcs)
	for _, tc := range []struct {
		name    string
		archive func(t *testing.T) []byte
		refused string // the message part, "" = passes
	}{
		{"both members good", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good})
		}, ""},
		{"platformd without -trimpath", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": noTrim, "platformctl": good})
		}, asset + ": bin/platformd was built without -trimpath"},
		{"platformctl with a VCS stamp", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": vcs})
		}, asset + ": bin/platformctl carries a VCS stamp"},
		{"platformd missing", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformctl": good})
		}, asset + ": bin/platformd is missing"},
		{"a text file as platformctl", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": []byte("#!/bin/sh\n")})
		}, asset + ": bin/platformctl is not a Go binary"},
		{"another Go binary unreproducible", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good, "gatewayd": vcs})
		}, asset + ": bin/gatewayd carries a VCS stamp"},
		{"not a gzip tar", func(t *testing.T) []byte {
			return []byte("not a binary\n")
		}, asset + " is not a gzip tar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			out, err := reproCheck(t, v, reproRelease(t, b.good, nil, tc.archive(t)), tmp)
			if tc.refused == "" {
				require.NoError(t, err, "a release whose server archive holds good binaries passes: %s", out)
				require.Contains(t, out, asset+"\n", "check prints the asset names")
			} else {
				require.Error(t, err, "the check refuses the release: %s", out)
				require.Contains(t, out, tc.refused)
				require.NotContains(t, out, tmp, "a message names the archive member, not the temporary path")
			}
			left, err := os.ReadDir(tmp)
			require.NoError(t, err)
			require.Empty(t, left, "check leaves no directory of its own behind")
		})
	}
}
