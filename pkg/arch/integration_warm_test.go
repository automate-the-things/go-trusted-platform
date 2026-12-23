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
)

// warmScript is the integration runner whose warm mode the integration-legs
// stage of the devcontainer Dockerfile runs (#1119, #3155).
const warmScript = "build/docker/devcontainer/run-integration-tests.sh"

// warmScriptParts returns the runner's WARM_VET_FLAGS assignment and its
// warm_packages and warm_target functions, which the warm stage runs once per
// suite target.
func warmScriptParts(t *testing.T) (flagsLine, funcs string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), warmScript))
	require.NoError(t, err)
	src := string(raw)
	flagsLine = warmScriptLine(t, src, "WARM_VET_FLAGS=(")
	return flagsLine, warmScriptFunc(t, src, "warm_packages") + warmScriptFunc(t, src, "warm_target")
}

// warmScriptFunc returns the runner's function name, from its `name() {` line
// to its closing brace.
func warmScriptFunc(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "\n"+name+"() {\n")
	require.GreaterOrEqual(t, start, 0, "%s defines no %s", warmScript, name)
	end := strings.Index(src[start:], "\n}\n")
	require.Greater(t, end, 0, "%s: %s has no closing brace", warmScript, name)
	return src[start : start+end+3]
}

// warmScriptLine returns the runner's line that starts with prefix.
func warmScriptLine(t *testing.T, src, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	require.Failf(t, "missing line", "%s has no line starting %q", warmScript, prefix)
	return ""
}

// warmFakeGo is a go command that logs each call's arguments to $GO_LOG, one call
// per line. `go list -tags <tags> <pkg>...` prints the packages; a `go vet`
// naming $FAIL_PKG fails, as a vet finding or a compile error would. A call
// made with CGO_ENABLED set logs it first, as CGO_ENABLED=<v>. Every
// other call succeeds and prints nothing.
const warmFakeGo = `#!/usr/bin/env bash
printf '%s%s\n' "${CGO_ENABLED:+CGO_ENABLED=$CGO_ENABLED }" "$*" >> "$GO_LOG"
if [ "$1" = list ] && [ "$2" = -tags ]; then
    shift 3
    printf '%s\n' "$@"
    exit 0
fi
if [ "$1" = vet ] && [ -n "${FAIL_PKG:-}" ]; then
    for a in "$@"; do [ "$a" = "$FAIL_PKG" ] && exit 1; done
fi
exit 0
`

// runWarmTarget runs the runner's warm_target on a target of two packages
// against warmFakeGo and returns the go calls it made and its output.
func runWarmTarget(t *testing.T, failPkg string) (calls []string, out string) {
	t.Helper()
	flagsLine, funcs := warmScriptParts(t)
	return runWarmHarness(t, failPkg, flagsLine, funcs, "warm_target pair")
}

// runWarmHarness runs the given runner parts and command under bash against
// warmFakeGo (and the same fake as make), with the run's tags and a target of
// two packages, and returns the go calls made and the output.
// warmHarnessCallerVars are the variables the warm harness or its fake go
// command reads, which a runner may export: a pool runner exports
// CGO_ENABLED=1, and the fake go command would log every call with it.
var warmHarnessCallerVars = []string{"CGO_ENABLED", "FAIL_PKG", "GO_LOG", "GOFLAGS", "BUILD_TAGS"}

// warmHarnessEnv returns environ without warmHarnessCallerVars, so a call
// is logged with CGO_ENABLED only when the script itself sets it.
func warmHarnessEnv(environ []string) []string {
	env := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(warmHarnessCallerVars, name) {
			env = append(env, kv)
		}
	}
	return env
}

func runWarmHarness(t *testing.T, failPkg string, parts ...string) (calls []string, out string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found; the integration runner is a bash script")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go"), []byte(warmFakeGo), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "make"), []byte(warmFakeGo), 0o755))
	log := filepath.Join(dir, "go.log")
	harness := strings.Join(append([]string{
		"set -u",
		`BUILD_TAGS="integration iam"`,
		`declare -A TARGET_PACKAGES=([pair]="./suite/a ./suite/b")`,
		"compile_check() { return 0; }",
		"select_platform_build_dir() { PLATFORM_BUILD_DIR=" + dir + "; }",
	}, parts...), "\n")
	cmd := exec.CommandContext(t.Context(), bash, "-c", harness)
	cmd.Env = append(warmHarnessEnv(os.Environ()),
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GO_LOG="+log, "FAIL_PKG="+failPkg)
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "warm harness: %s", b)
	raw, err := os.ReadFile(log)
	require.NoError(t, err, "the warm harness called no go command; output:\n%s", b)
	return strings.Split(strings.TrimSpace(string(raw)), "\n"), string(b)
}

// TestIntegrationWarmLinksNothing: the warm stage compiles a target's
// packages and test variants and runs go test's vet on them, and never runs
// `go test` or `go build`, which link a binary the go command does not cache
// (#3155: the linking was most of a seeded warm stage's 6.5 minutes).
func TestIntegrationWarmLinksNothing(t *testing.T) {
	calls, out := runWarmTarget(t, "")
	var compiled, vetted bool
	for _, c := range calls {
		verb := strings.Fields(c)[0]
		require.NotContains(t, []string{"test", "build", "run", "install"}, verb,
			"warm_target ran `go %s`, which links; output:\n%s", c, out)
		if strings.HasPrefix(c, "list -e -test -export -tags integration iam ") &&
			strings.HasSuffix(c, " ./suite/a ./suite/b") {
			compiled = true
		}
		if c == "vet -tags integration iam -atomic -bools -buildtag -directive -errorsas -ifaceassert -nilfunc -printf -slog -stdversion -stringintconv -tests ./suite/a ./suite/b" {
			vetted = true
		}
	}
	require.True(t, compiled, "no `go list -e -test -export` of both packages under the run's tags; calls:\n%s", strings.Join(calls, "\n"))
	require.True(t, vetted, "no `go vet` of both packages with WARM_VET_FLAGS under the run's tags; calls:\n%s", strings.Join(calls, "\n"))
	require.NotContains(t, out, "WARNING")
}

// TestIntegrationWarmIgnoresCallerEnvironment runs the warm harness as a pool
// runner does, with CGO_ENABLED=1 and RUNNER_ENVIRONMENT=self-hosted
// exported: no call is logged with the caller's CGO_ENABLED, and the vet of
// both packages still runs with WARM_VET_FLAGS.
func TestIntegrationWarmIgnoresCallerEnvironment(t *testing.T) {
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("RUNNER_ENVIRONMENT", "self-hosted")
	t.Setenv("GOFLAGS", "-mod=mod")
	calls, out := runWarmTarget(t, "")
	var vetted bool
	for _, c := range calls {
		require.False(t, strings.HasPrefix(c, "CGO_ENABLED="),
			"warm_target logged the caller's CGO_ENABLED: %s; output:\n%s", c, out)
		if c == "vet -tags integration iam -atomic -bools -buildtag -directive -errorsas -ifaceassert -nilfunc -printf -slog -stdversion -stringintconv -tests ./suite/a ./suite/b" {
			vetted = true
		}
	}
	require.True(t, vetted, "no `go vet` of both packages under a pool runner's environment; calls:\n%s", strings.Join(calls, "\n"))
}

// TestIntegrationWarmReportsFailingPackage: when one package of a target
// fails, warm_target names that package, and only it, and still warms the
// other one, as the leg that runs the suite reports the failure itself.
func TestIntegrationWarmReportsFailingPackage(t *testing.T) {
	calls, out := runWarmTarget(t, "./suite/b")
	require.Contains(t, out, "WARNING: the test binary of ./suite/b (pair) does not compile")
	require.NotContains(t, out, "./suite/a (pair)")
	var aloneA bool
	for _, c := range calls {
		if strings.HasPrefix(c, "vet ") && strings.HasSuffix(c, " -tests ./suite/a") {
			aloneA = true
		}
	}
	require.True(t, aloneA, "after the batch failed, ./suite/a was not vetted on its own; calls:\n%s", strings.Join(calls, "\n"))
}

// TestIntegrationWarmDaemonsLinkNothing: the warm stage compiles platformd,
// platformctl and gatewayd under the run's tags, and platformctl-static
// CGO_ENABLED=0 under the static tags, with the ldflags the run's builds pass
// (a main package's compile is keyed on them), and links none of them: each
// run links its own (#3155).
func TestIntegrationWarmDaemonsLinkNothing(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), warmScript))
	require.NoError(t, err)
	src := string(raw)
	ldLine := warmScriptLine(t, src, "LDFLAGS=")
	ld := strings.Trim(strings.TrimPrefix(ldLine, "LDFLAGS="), `"`)
	calls, out := runWarmHarness(t, "", ldLine,
		warmScriptFunc(t, src, "download_modules"),
		warmScriptFunc(t, src, "warm_compile"),
		warmScriptFunc(t, src, "warm_daemons"),
		"unset CGO_ENABLED",
		"warm_daemons")
	joined := strings.Join(calls, "\n")
	for _, c := range calls {
		verb := strings.Fields(strings.TrimPrefix(c, "CGO_ENABLED=0 "))[0]
		require.NotContains(t, []string{"test", "build", "run", "install"}, verb,
			"warm_daemons ran `go %s`, which links; output:\n%s", c, out)
	}
	require.Contains(t, calls,
		"list -e -export -buildvcs=false -tags integration iam -ldflags "+ld+
			` -f {{if .Error}}{{.ImportPath}}: {{.Error}}{{"\n"}}{{end}} ./cmd/platformd/ ./cmd/platformctl/ ./cmd/gatewayd/`,
		"the daemons are not compiled under the run's tags and ldflags; calls:\n%s", joined)
	require.Contains(t, calls,
		"CGO_ENABLED=0 list -e -export -buildvcs=false -tags osusergo netgo integration iam -ldflags "+ld+
			` -f {{if .Error}}{{.ImportPath}}: {{.Error}}{{"\n"}}{{end}} ./cmd/platformctl/`,
		"platformctl-static is not compiled CGO_ENABLED=0 under the static tags; calls:\n%s", joined)
	var initrd bool
	for _, c := range calls {
		if strings.Contains(c, " platform-initrd PLATFORM_INITRD=/tmp/platform-initrd") {
			initrd = true
		}
	}
	require.True(t, initrd, "platform-initrd is not built from its make target; calls:\n%s", joined)
}

// TestIntegrationWarmVetFlags: WARM_VET_FLAGS is the vet analyzer set this
// go command's `go test` passes the vet tool for a package under test. The
// vet cache key holds the flags, so with any other set the warm stage caches
// none of the vet actions a leg's `go test` runs, and every leg vets the whole
// dependency graph again. A Go upgrade that changes the set fails here.
func TestIntegrationWarmVetFlags(t *testing.T) {
	goCmd, err := exec.LookPath("go")
	require.NoError(t, err, "go not found")
	flagsLine, _ := warmScriptParts(t)
	want := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(flagsLine, "WARM_VET_FLAGS=("), ")"))

	dir := t.TempDir()
	files := map[string]string{
		"go.mod":    "module warmprobe\n\ngo 1.22\n",
		"p.go":      "package p\n",
		"p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestP(t *testing.T) {}\n",
	}
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	// -n prints the commands, vet's among them, and runs none.
	cmd := exec.CommandContext(t.Context(), goCmd, "test", "-c", "-n", "-o", filepath.Join(dir, "p.test"), ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "go test -c -n: %s", b)
	var got []string
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if filepath.Base(f) == "vet" && i+1 < len(fields) && strings.HasPrefix(fields[i+1], "-") {
				got = fields[i+1:]
				if n := len(got); n > 0 && strings.HasSuffix(got[n-1], "vet.cfg") {
					got = got[:n-1]
				}
			}
		}
	}
	require.NotEmpty(t, got, "go test -c -n printed no vet command:\n%s", b)
	require.Equal(t, got, want, "%s WARM_VET_FLAGS is not the vet set `go test` passes; set it to the go command's", warmScript)
}
