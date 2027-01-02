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
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// scripts/check-proto-breaking.sh (SPEC row public-surface-stability,
// docs/plans/2993.md slice 3) refuses a breaking change of the gRPC API that
// does not raise WireVersion by one. Each test runs the real script, with the
// real buf.yaml, on a small repository: a base commit and a change on top.

const (
	protoBreakingScript  = "scripts/check-proto-breaking.sh"
	protoBreakingDir     = "pkg/api/grpc/proto"
	protoBreakingVersion = "pkg/api/wireversion/wireversion.go"
	protoBreakingConfig  = protoBreakingDir + "/buf.yaml"
	protoBreakingFile    = protoBreakingDir + "/thing.proto"
	protoBreakingList    = "docs/public-surface/surfaces.yaml"

	protoBase = `syntax = "proto3";
package t.v1;
import "google/protobuf/timestamp.proto";
message Thing {
  string name = 1;
  google.protobuf.Timestamp at = 2;
}
`
)

var (
	protoAdditive = strings.Replace(protoBase, "at = 2;", "at = 2;\n  string note = 3;", 1)
	protoBreaking = strings.Replace(protoBase, "string name = 1;", "int64 name = 1;", 1)
	protoInvalid  = protoBase + "message {\n"
)

// wireVersionSource is a wireversion.go that holds number.
func wireVersionSource(number string) string {
	return "package wireversion\n\n// WireVersion is the number.\nconst WireVersion = " + number + "\n"
}

// pinnedBuf returns the buf `make check-proto-breaking` hands the script: the
// one the toolchain image bakes, else the one the Makefile builds from
// build/tools-src/buf. It fails when there is none; it never skips.
var pinnedBuf = sync.OnceValues(func() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	root := filepath.Dir(filepath.Dir(wd))
	run := func(args ...string) (string, error) {
		cmd := exec.Command("make", append([]string{"-s", "--no-print-directory"}, args...)...)
		cmd.Dir = root
		cmd.Env = makeEnv()
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	if _, err := run("install-buf"); err != nil {
		return "", err
	}
	path, err := run("--eval", "print-buf-under-test: ; @:$(info $(abspath $(BUF)))", "print-buf-under-test")
	if err != nil {
		return "", err
	}
	_, err = os.Stat(path)
	return path, err
})

// protoRepo is a fixture repository. A file mapped to "" is removed.
type protoRepo struct {
	dir string
	env []string
}

func newProtoRepo(t *testing.T, base, change map[string]string) protoRepo {
	t.Helper()
	buf, err := pinnedBuf()
	require.NoError(t, err, "make install-buf gives the pinned buf")

	r := protoRepo{dir: t.TempDir()}
	// The proxies answer nothing: a buf that asked a registry would fail.
	r.env = append(releaseGitEnv(r.dir),
		"BUF="+buf, "PROTO_BREAKING_BASE=",
		"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=",
		"http_proxy=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "no_proxy=")
	root := repoRoot(t)
	for _, rel := range []string{protoBreakingScript, protoBreakingConfig} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		r.write(t, rel, string(data))
	}
	r.write(t, protoBreakingList, "frozen: false\n")
	releaseGit(t, r.dir, "init", "-q", "-b", "main")
	r.commit(t, "base", base)
	r.commit(t, "change", change)
	return r
}

func (r protoRepo) write(t *testing.T, rel, text string) {
	t.Helper()
	path := filepath.Join(r.dir, rel)
	if text == "" {
		require.NoError(t, os.RemoveAll(path))
		return
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
}

func (r protoRepo) commit(t *testing.T, msg string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		r.write(t, rel, text)
	}
	releaseGit(t, r.dir, "add", "-A")
	releaseGit(t, r.dir, "commit", "-q", "--allow-empty", "-m", msg)
}

// check runs the script, with env over the fixture's, and returns its output
// and whether it passed.
func (r protoRepo) check(t *testing.T, env ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command("bash", protoBreakingScript)
	cmd.Dir = r.dir
	cmd.Env = append(append([]string{}, r.env...), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit, "the script starts")
	}
	return string(out), err == nil
}

func protoTree(proto, version string) map[string]string {
	return map[string]string{protoBreakingFile: proto, protoBreakingVersion: wireVersionSource(version)}
}

// TestProtoBreaking_BreakWithoutVersionFails: a breaking change that leaves
// WireVersion alone, or raises it by more than one, fails and names the break.
//
// Public surface guard: proto-breaking.
func TestProtoBreaking_BreakWithoutVersionFails(t *testing.T) {
	t.Parallel()
	for name, version := range map[string]string{"unchanged": "4", "raised by two": "6"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, ok := newProtoRepo(t, protoTree(protoBase, "4"), protoTree(protoBreaking, version)).check(t)
			require.False(t, ok, out)
			require.Contains(t, out, `Field "1" with name "name" on message "Thing" changed type`)
			require.Contains(t, out, "set WireVersion to 5")
		})
	}
	t.Run("a removed file", func(t *testing.T) {
		t.Parallel()
		base := protoTree(protoBase, "4")
		base[protoBreakingDir+"/other.proto"] = "syntax = \"proto3\";\npackage t.v1;\nmessage Other {}\n"
		out, ok := newProtoRepo(t, base, map[string]string{protoBreakingDir + "/other.proto": ""}).check(t)
		require.False(t, ok, out)
		require.Contains(t, out, "other.proto")
		require.Contains(t, out, "set WireVersion to 5")
	})
}

// TestProtoBreaking_BreakWithVersionPasses: the same break passes when
// WireVersion rises by one in the same change; a base without the file is 0.
func TestProtoBreaking_BreakWithVersionPasses(t *testing.T) {
	t.Parallel()
	out, ok := newProtoRepo(t, protoTree(protoBase, "4"), protoTree(protoBreaking, "5")).check(t)
	require.True(t, ok, out)
	require.Contains(t, out, "WireVersion rose from 4 to 5")

	out, ok = newProtoRepo(t, map[string]string{protoBreakingFile: protoBase}, protoTree(protoBreaking, "1")).check(t)
	require.True(t, ok, out)
	require.Contains(t, out, "WireVersion rose from 0 to 1")
}

// TestProtoBreaking_RaisedVersionFailsWhenFrozen: once the surfaces are frozen
// a raised WireVersion accepts no breaking change; an addition still passes.
func TestProtoBreaking_RaisedVersionFailsWhenFrozen(t *testing.T) {
	t.Parallel()
	frozen := func(proto, version string) map[string]string {
		tree := protoTree(proto, version)
		tree[protoBreakingList] = "# the switch\nfrozen: true # set by the owner\n"
		return tree
	}
	for _, version := range []string{"4", "5"} {
		out, ok := newProtoRepo(t, frozen(protoBase, "4"), frozen(protoBreaking, version)).check(t)
		require.False(t, ok, out)
		require.Contains(t, out, `Field "1" with name "name" on message "Thing" changed type`)
		require.Contains(t, out, "no WireVersion accepts it (it is 4 -> "+version+")")
	}
	out, ok := newProtoRepo(t, frozen(protoBase, "4"), frozen(protoAdditive, "5")).check(t)
	require.True(t, ok, out)
}

// TestProtoBreaking_AdditivePasses: a new field needs no new number, and
// PROTO_BREAKING_BASE compares with another commit than HEAD^1.
func TestProtoBreaking_AdditivePasses(t *testing.T) {
	t.Parallel()
	r := newProtoRepo(t, protoTree(protoBase, "4"), protoTree(protoAdditive, "4"))
	out, ok := r.check(t)
	require.True(t, ok, out)
	require.Contains(t, out, "no breaking change since HEAD^1")

	// The field goes again: a break since HEAD^1, none since HEAD~2.
	r.commit(t, "remove the field", protoTree(protoBase, "4"))
	out, ok = r.check(t)
	require.False(t, ok, out)
	out, ok = r.check(t, "PROTO_BREAKING_BASE=HEAD~2")
	require.True(t, ok, out)
}

// TestProtoBreaking_MissingBufFails: no buf is a failure that says how to get
// it, on a change that would pass and with the number raised.
func TestProtoBreaking_MissingBufFails(t *testing.T) {
	t.Parallel()
	r := newProtoRepo(t, protoTree(protoBase, "4"), protoTree(protoAdditive, "5"))
	for _, buf := range []string{"", filepath.Join(r.dir, "nosuch", "buf"), r.dir} {
		out, ok := r.check(t, "BUF="+buf)
		require.False(t, ok, "BUF=%q: %s", buf, out)
		require.Contains(t, out, "buf is missing")
		require.Contains(t, out, "make install-buf")
	}
}

// TestProtoBreaking_LoweredVersionFails: a number below the base's fails with
// and without a breaking change.
func TestProtoBreaking_LoweredVersionFails(t *testing.T) {
	t.Parallel()
	for name, proto := range map[string]string{"no change": protoBase, "additive": protoAdditive, "breaking": protoBreaking} {
		t.Run(name, func(t *testing.T) {
			out, ok := newProtoRepo(t, protoTree(protoBase, "4"), protoTree(proto, "3")).check(t)
			require.False(t, ok, out)
			require.Contains(t, out, "WireVersion fell from 4 to 3")
		})
	}
}

// TestProtoBreaking_UnknownAnswerFails: whatever keeps the script from an
// answer fails it, also when WireVersion rose by one.
func TestProtoBreaking_UnknownAnswerFails(t *testing.T) {
	t.Parallel()
	raised := func(proto string) map[string]string { return protoTree(proto, "5") }
	for _, tc := range []struct {
		name         string
		base, change map[string]string
		env          []string
		want         string
	}{
		{name: "the base is no commit", base: protoTree(protoBase, "4"), change: raised(protoAdditive),
			env: []string{"PROTO_BREAKING_BASE=no-such-ref"}, want: "base 'no-such-ref' is not a commit"},
		{name: "this tree does not compile", base: protoTree(protoBase, "4"), change: raised(protoInvalid),
			want: "could not compile " + protoBreakingDir + " in this tree"},
		{name: "the base does not compile", base: protoTree(protoInvalid, "4"), change: raised(protoBase),
			want: "could not compile " + protoBreakingDir + " of base HEAD^1"},
		{name: "the base has no proto", base: map[string]string{protoBreakingVersion: wireVersionSource("4")}, change: raised(protoBase),
			want: "has no .proto file"},
		{name: "this tree's number cannot be read", base: protoTree(protoBase, "4"), change: protoTree(protoBase, "4 + 1"),
			want: "cannot read WireVersion from " + protoBreakingVersion + " in this tree"},
		{name: "the base's number cannot be read", base: protoTree(protoBase, "four"), change: raised(protoBase),
			want: "cannot read WireVersion from " + protoBreakingVersion + " in base HEAD^1"},
		{name: "this tree has no number", base: protoTree(protoBase, "4"), change: map[string]string{protoBreakingVersion: ""},
			want: protoBreakingVersion + " is missing in this tree"},
		{name: "this tree has no list of surfaces", base: protoTree(protoBase, "4"), change: map[string]string{protoBreakingList: ""},
			want: protoBreakingList + " is missing in this tree"},
		{name: "the list has no freeze switch", base: protoTree(protoBase, "4"), change: map[string]string{protoBreakingList: "surfaces: []\n"},
			want: "cannot read the freeze switch from " + protoBreakingList},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, ok := newProtoRepo(t, tc.base, tc.change).check(t, tc.env...)
			require.False(t, ok, out)
			require.Contains(t, out, tc.want)
		})
	}

	// A buf that compiles both trees and then cannot compare them: another
	// exit status than 100, or 100 without a finding.
	for name, end := range map[string]string{"exit 1": "exit 1", "exit 100 without a finding": "exit 100"} {
		t.Run("buf breaking: "+name, func(t *testing.T) {
			t.Parallel()
			r := newProtoRepo(t, protoTree(protoBase, "4"), raised(protoBreaking))
			buf, err := pinnedBuf()
			require.NoError(t, err)
			fake := filepath.Join(t.TempDir(), "buf")
			script := "#!/bin/sh\n[ \"$1\" != breaking ] || " + end + "\nexec '" + buf + "' \"$@\"\n"
			require.NoError(t, writeExecutable(fake, []byte(script), 0o700))
			out, ok := r.check(t, "BUF="+fake)
			require.False(t, ok, out)
			require.Contains(t, out, "buf could not compare the trees")
		})
	}
}

// TestProtoBreaking_LintJobRunsTheCheck: the lint job runs the check in the
// toolchain image right after fmt-check, on a checkout that holds HEAD^1 on
// every event, and a .proto file is code to preflight's path filters.
func TestProtoBreaking_LintJobRunsTheCheck(t *testing.T) {
	root := repoRoot(t)
	steps := loadAffectedWorkflow(t, root).Jobs["lint"].Steps
	require.NotEmpty(t, steps)
	require.Equal(t, "2", steps[0].With["fetch-depth"], "HEAD^1 is in the checkout on every event")

	fmtCheck := affectedStepIndex(steps, "make fmt-check")
	check := affectedStepIndex(steps, "make check-proto-breaking")
	require.NotEqual(t, -1, fmtCheck)
	require.Equal(t, fmtCheck+1, check, "the check runs right after make fmt-check")
	require.Equal(t, `scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" make check-proto-breaking`, strings.TrimSpace(steps[check].Run))
	require.Equal(t, steps[fmtCheck].If, steps[check].If)
	require.NotEmpty(t, steps[check].Env["IN_IMAGE_MEMORY"])

	data, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	var wf struct {
		Env map[string]string `yaml:"env"`
	}
	require.NoError(t, yaml.Unmarshal(data, &wf))
	const proto = protoBreakingDir + "/daemon.proto"
	for name, want := range map[string]bool{"CODE_PATTERN": true, "DOCS_ONLY_PATTERN": false, "GO_SCOPE_SKIP_PATTERN": false} {
		pattern := wf.Env[name]
		require.NotEmpty(t, pattern, name)
		require.Equal(t, want, regexp.MustCompile(pattern).MatchString(proto), "%s on %s", name, proto)
	}
}
