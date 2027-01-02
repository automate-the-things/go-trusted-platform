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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	t.Parallel()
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
	t.Parallel()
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
// module at mod into the file bin and returns its bytes.
func reproBuild(mod, bin string, flags ...string) ([]byte, error) {
	args := append([]string{"build"}, flags...)
	cmd := exec.Command("go", append(args, "-o", bin, ".")...)
	cmd.Dir = mod
	// off: `make test-fips` exports a module version, and a release binary has none.
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOFIPS140=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("go build: %w: %s", err, out)
	}
	return os.ReadFile(bin)
}

// reproBinaries are three builds of one main package in a git checkout of
// its own: good with -trimpath -buildvcs=false, noTrim without -trimpath and
// vcs with a VCS stamp.
type reproBinaries struct{ good, noTrim, vcs string }

// reproBinaryData builds each binary once for the whole package; the tests
// only read them.
var reproBinaryData = sync.OnceValues(func() (data map[string][]byte, err error) {
	tmp, err := os.MkdirTemp("", "repro-binaries-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	// A module in a git checkout of its own, so a build without
	// -buildvcs=false stamps it.
	mod := filepath.Join(tmp, "mod")
	if err := os.Mkdir(mod, 0o700); err != nil {
		return nil, err
	}
	for name, text := range map[string]string{
		"go.mod":  "module example.com/repro\n\ngo 1.22\n",
		"main.go": "package main\n\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(mod, name), []byte(text), 0o600); err != nil {
			return nil, err
		}
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "m"},
	} {
		git := exec.Command("git", args...)
		git.Dir = mod
		if out, err := git.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("git %v: %w: %s", args, err, out)
		}
	}
	data = map[string][]byte{}
	for name, flags := range map[string][]string{
		"good":   {"-trimpath", "-buildvcs=false"},
		"notrim": {"-buildvcs=false"},
		"vcs":    {"-trimpath", "-buildvcs=true"},
	} {
		if data[name], err = reproBuild(mod, filepath.Join(tmp, name), flags...); err != nil {
			return nil, err
		}
	}
	return data, nil
})

// buildReproBinaries writes the caller's own copy of the binaries.
func buildReproBinaries(t *testing.T) reproBinaries {
	t.Helper()
	data, err := reproBinaryData()
	require.NoError(t, err)
	dir := t.TempDir()
	file := func(name string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data[name], 0o600))
		return path
	}
	return reproBinaries{good: file("good"), noTrim: file("notrim"), vcs: file("vcs")}
}

// reproServerAsset is the name of the server archive of release v.
func reproServerAsset(v string) string {
	return "go-trusted-platform-server-" + v + "-linux-amd64.tar.gz"
}

// reproTar is a gzip tar of the given headers, each regular file holding
// body[its name].
func reproTar(t *testing.T, headers []tar.Header, body map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := range headers {
		h := headers[i]
		h.Size = int64(len(body[h.Name]))
		require.NoError(t, tw.WriteHeader(&h))
		_, err := tw.Write(body[h.Name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// reproServerArchive is a gzip tar of the server of release v as build
// writes it: <server name>/ with bin/ holding the given members, config.yaml
// and start.sh.
func reproServerArchive(t *testing.T, v string, bin map[string][]byte) []byte {
	t.Helper()
	top := "go-trusted-platform-server-" + v + "/"
	headers := []tar.Header{
		{Typeflag: tar.TypeDir, Name: top, Mode: 0o755},
		{Typeflag: tar.TypeDir, Name: top + "bin/", Mode: 0o755},
	}
	body := map[string][]byte{
		top + "config.yaml": []byte("tpm:\n  simulator: true\n"),
		top + "start.sh":    []byte("#!/bin/sh\nexec bin/platformd serve\n"),
	}
	members := make([]string, 0, len(bin))
	for m := range bin {
		members = append(members, m)
	}
	sort.Strings(members)
	for _, m := range members {
		headers = append(headers, tar.Header{Typeflag: tar.TypeReg, Name: top + "bin/" + m, Mode: 0o755})
		body[top+"bin/"+m] = bin[m]
	}
	headers = append(headers,
		tar.Header{Typeflag: tar.TypeReg, Name: top + "config.yaml", Mode: 0o644},
		tar.Header{Typeflag: tar.TypeReg, Name: top + "start.sh", Mode: 0o755})
	return reproTar(t, headers, body)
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

// reproCheck runs release-assets.sh check on dir with TMPDIR tmp and the
// given environment settings.
func reproCheck(t *testing.T, v, dir, tmp string, env ...string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "check", v, dir)
	cmd.Dir = root
	cmd.Env = append(append(os.Environ(), "TMPDIR="+tmp), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

// TestReleaseAssetsBuildIgnoresTheUmask: the modes in the server archive and
// the SDK package are the release's own, whatever umask it is built under.
// Stubs stand for make, npm and node; the archives are the script's work.
func TestReleaseAssetsBuildIgnoresTheUmask(t *testing.T) {
	const v = "1.2.3-alpha"
	repo := t.TempDir()
	for name, text := range map[string]string{
		"configs/platform/standalone/web-test.example.yaml": "tpm:\n  simulator: false\n  device: none\n",
		"configs/softhsm.conf":                              "directories.tokendir = tokens\n",
		"sdk/javascript/package.json":                       "{}\n",
	} {
		file := filepath.Join(repo, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, []byte(text), 0o600))
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "m"},
	} {
		git := exec.Command("git", args...)
		git.Dir = repo
		out, err := git.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}

	stubs := t.TempDir()
	for name, body := range map[string]string{
		"make": `mkdir -p bin/aarch64
for f in platformd platformctl gatewayd; do cp "$GOOD" "bin/$f"; cp "$GOOD" "bin/aarch64/$f"; done
for a; do case $a in PLATFORMD=*) cp "$GOOD" "${a#*=}" ;; esac; done
`,
		"npm": `[ "$1" = pack ] || exit 0
for dir; do :; done
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - . | gzip -n > "$dir/sdk.tgz"
printf 'filename=sdk.tgz\nintegrity=sha512-%s\n' "$(openssl dgst -sha512 -binary "$dir/sdk.tgz" | base64 -w0)"
`,
		"node": `. "$4"
case $3 in filename) echo "$filename" ;; integrity) echo "$integrity" ;; esac
`,
	} {
		require.NoError(t, writeExecutable(filepath.Join(stubs, name), []byte("#!/bin/sh\nset -e\n"+body), 0o755))
	}

	script := filepath.Join(repoRoot(t), releaseAssetsScript)
	build := func(umask string) string {
		dir := filepath.Join(t.TempDir(), "assets")
		cmd := exec.Command("sh", "-c", `umask "$1"; exec bash "$2" build "$3" "$4"`, "sh", umask, script, v, dir)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GOOD="+buildReproBinaries(t).good,
			"PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return dir
	}
	open, closed := build("022"), build("077")
	for _, name := range releaseAssetNames {
		require.True(t, bytes.Equal(readFile(t, filepath.Join(open, name)), readFile(t, filepath.Join(closed, name))),
			"%s differs between a build under umask 022 and one under 077", name)
	}
}

func TestReleaseAssetsCheckRefusesAnUnreproducibleBinary(t *testing.T) {
	t.Parallel()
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

// reproStubPath is a PATH whose first directory holds an executable shell
// script name with the given body, in which $real is the tool it stands for.
func reproStubPath(t *testing.T, name, body string) string {
	t.Helper()
	real, err := exec.LookPath(name)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, writeExecutable(filepath.Join(dir, name),
		[]byte("#!/bin/sh\nreal='"+real+"'\n"+body), 0o700)) // #nosec G306 -- the stub must be executable
	return "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// #3587: a listing of the archive's bin/ that fails refuses the release,
// also when it had already printed members that pass.
func TestReleaseAssetsCheckRefusesAFailedServerArchiveListing(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	b := buildReproBinaries(t)
	good := readFile(t, b.good)
	dir := reproRelease(t, b.good, nil, reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good}))
	for _, tc := range []struct{ name, tool, body string }{
		// Only the listing of the unpacked bin/ fails, not that of the release.
		{"find", "find", "\"$real\" \"$@\" || exit\ncase $1 in */bin) exit 1 ;; esac\n"},
		{"sort", "sort", "\"$real\" \"$@\" || exit\ncase $* in *-z*) exit 1 ;; esac\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			out, err := reproCheck(t, v, dir, tmp, reproStubPath(t, tc.tool, tc.body))
			require.Error(t, err, "the check refuses the release: %s", out)
			require.Contains(t, out, reproServerAsset(v)+": cannot list the files in bin/")
			left, err := os.ReadDir(tmp)
			require.NoError(t, err)
			require.Empty(t, left, "check leaves no directory of its own behind")
		})
	}
}

// #3830: a list of the names in bin/ that stops being readable after a member
// that passes refuses the release: read reports an I/O error as it does the
// end of the file. The stub empties the list while its first member is
// checked, so the reader never sees platformd, which must not pass.
func TestReleaseAssetsCheckRefusesAServerArchiveListNotReadToItsEnd(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	b := buildReproBinaries(t)
	dir := reproRelease(t, b.good, nil, reproServerArchive(t, v, map[string][]byte{
		"platformctl": readFile(t, b.good),
		"platformd":   readFile(t, b.vcs),
	}))
	tmp := t.TempDir()
	out, err := reproCheck(t, v, dir, tmp, reproStubPath(t, "go",
		"case $3 in */tree/*/bin/platformctl) : > \"${3%/tree/*}/members\" || exit ;; esac\nexec \"$real\" \"$@\"\n"))
	require.Error(t, err, "the check refuses the release: %s", out)
	require.Contains(t, out, reproServerAsset(v)+": cannot read the whole list of the files in bin/")
	left, err := os.ReadDir(tmp)
	require.NoError(t, err)
	require.Empty(t, left, "check leaves no directory of its own behind")
}

// #3587: tar restores the modes of the archive's directories, and an
// unprivileged user cannot remove files from a directory without write
// permission.
func TestReleaseAssetsCheckRemovesAReadOnlyServerArchive(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	b := buildReproBinaries(t)
	top := "go-trusted-platform-server-" + v + "/"
	archive := func(bin []byte) []byte {
		return reproTar(t, []tar.Header{
			{Typeflag: tar.TypeDir, Name: top, Mode: 0o555},
			{Typeflag: tar.TypeDir, Name: top + "bin/", Mode: 0o555},
			{Typeflag: tar.TypeReg, Name: top + "bin/platformd", Mode: 0o555},
			{Typeflag: tar.TypeReg, Name: top + "bin/platformctl", Mode: 0o555},
			{Typeflag: tar.TypeDir, Name: top + "etc/", Mode: 0},
			{Typeflag: tar.TypeReg, Name: top + "etc/softhsm.conf", Mode: 0},
		}, map[string][]byte{top + "bin/platformd": bin, top + "bin/platformctl": bin})
	}
	for _, tc := range []struct {
		name    string
		bin     string
		refused bool
	}{
		{"a release that passes", b.good, false},
		{"a release that is refused", b.vcs, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			dir := reproRelease(t, b.good, nil, archive(readFile(t, tc.bin)))
			out, err := reproCheck(t, v, dir, tmp)
			if tc.refused {
				require.Error(t, err, "the check refuses the release: %s", out)
				require.Contains(t, out, "carries a VCS stamp")
			} else {
				require.NoError(t, err, "read-only directories do not fail the check: %s", out)
			}
			left, err := os.ReadDir(tmp)
			require.NoError(t, err)
			require.Empty(t, left, "check leaves no directory of its own behind")
		})
	}
}

func TestReleaseAssetsCheckReportsAFailedCleanup(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	b := buildReproBinaries(t)
	good := readFile(t, b.good)
	dir := reproRelease(t, b.good, nil, reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good}))
	tmp := t.TempDir()
	out, err := reproCheck(t, v, dir, tmp, reproStubPath(t, "rm", "exit 1\n"))
	require.Error(t, err, "a directory left behind fails the check: %s", out)
	require.Contains(t, out, "cannot remove "+tmp+string(os.PathSeparator))
	require.Contains(t, out, "where "+reproServerAsset(v)+" was unpacked")
}

func TestReleaseAssetsCheckReadsTheServerArchive(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	asset := reproServerAsset(v)
	top := "go-trusted-platform-server-" + v + "/"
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
		{"a name with a line break hides no member", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good, "platformd\nplatformctl": vcs})
		}, asset + ": a file name in bin/ holds a control character"},
		{"a name with a tab", func(t *testing.T) []byte {
			return reproServerArchive(t, v, map[string][]byte{"platformd": good, "platformctl": good, "platformd\tx": good})
		}, asset + ": a file name in bin/ holds a control character"},
		{"bin is a symbolic link", func(t *testing.T) []byte {
			return reproTar(t, []tar.Header{
				{Typeflag: tar.TypeDir, Name: top, Mode: 0o755},
				{Typeflag: tar.TypeDir, Name: top + "real/", Mode: 0o755},
				{Typeflag: tar.TypeReg, Name: top + "real/platformd", Mode: 0o755},
				{Typeflag: tar.TypeReg, Name: top + "real/platformctl", Mode: 0o755},
				{Typeflag: tar.TypeSymlink, Name: top + "bin", Linkname: "real", Mode: 0o777},
			}, map[string][]byte{top + "real/platformd": noTrim, top + "real/platformctl": vcs})
		}, asset + ": " + top + "bin is missing or not a directory"},
		{"the server directory is a symbolic link", func(t *testing.T) []byte {
			return reproTar(t, []tar.Header{
				{Typeflag: tar.TypeDir, Name: "real/", Mode: 0o755},
				{Typeflag: tar.TypeDir, Name: "real/bin/", Mode: 0o755},
				{Typeflag: tar.TypeReg, Name: "real/bin/platformd", Mode: 0o755},
				{Typeflag: tar.TypeReg, Name: "real/bin/platformctl", Mode: 0o755},
				{Typeflag: tar.TypeSymlink, Name: strings.TrimSuffix(top, "/"), Linkname: "real", Mode: 0o777},
			}, map[string][]byte{"real/bin/platformd": good, "real/bin/platformctl": good})
		}, asset + ": " + strings.TrimSuffix(top, "/") + " is missing or not a directory"},
		{"not a gzip tar", func(t *testing.T) []byte {
			return []byte("not a binary\n")
		}, asset + " is not a gzip tar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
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
