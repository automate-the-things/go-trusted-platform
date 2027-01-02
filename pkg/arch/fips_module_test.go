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

// #3953 (SPEC row fips): a FIPS build names the exact Go Cryptographic Module
// it links in, from one Makefile variable, and the release check reads which
// module a binary holds from `go version -m`.

// fipsModulePin is the module version the Makefile pins.
const fipsModulePin = "v1.26.0"

// fipsClaim is the one sentence the product says about its FIPS build. The
// certificate is the module's: the product itself holds none.
const fipsClaim = "Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved mode."

// fipsMake runs make in this checkout without the FIPS settings of the
// caller, which `make test-fips` exports to the tests it runs.
func fipsMake(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"-s", "--no-print-directory"}, args...)...)
	cmd.Dir = repoRoot(t)
	for _, kv := range os.Environ() {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS", "WITH_FIPS", "FIPS_MODULE", "GOFIPS140":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.Output()
	require.NoError(t, err, "make %v", args)
	return strings.TrimSpace(string(out))
}

func TestMakefilePinsOneFIPSModule(t *testing.T) {
	t.Parallel()
	makefile := string(readFile(t, filepath.Join(repoRoot(t), "Makefile")))
	require.Len(t, regexp.MustCompile(`(?m)^[ \t]*(export[ \t]+)?FIPS_MODULE[ \t]*[:?+]?=`).FindAllString(makefile, -1), 1,
		"the Makefile sets FIPS_MODULE once")

	// Every GOFIPS140 a recipe or an export sets is the variable.
	settings := 0
	for n, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range regexp.MustCompile(`GOFIPS140[ \t]*[:?+]?=[ \t]*(.*)`).FindAllStringSubmatch(line, -1) {
			settings++
			require.Regexp(t, `^"?\$\(strip \$\(FIPS_MODULE\)\)`, m[1],
				"Makefile:%d sets GOFIPS140 to something else than $(FIPS_MODULE)", n+1)
		}
	}
	require.Positive(t, settings, "the Makefile sets no GOFIPS140")
	require.Equal(t, fipsModulePin, fipsMake(t, "print-fips-module"))
}

func TestMakefileExportsTheFIPSModuleOnlyToAFIPSBuild(t *testing.T) {
	t.Parallel()
	probe := func(args ...string) string {
		return fipsMake(t, append(args, "--eval", `_fips-env: ; @echo "[$$GOFIPS140]"`, "_fips-env")...)
	}
	require.Equal(t, "["+fipsModulePin+"]", probe("WITH_FIPS=1"), "a FIPS build pins the module")
	require.Equal(t, "[latest]", probe("WITH_FIPS=1", "FIPS_MODULE=latest"), "FIPS_MODULE selects another module")
	require.Equal(t, "[]", probe(), "a standard build names no module")
	// Go refuses GOFIPS140 together with the purego tag.
	require.NotContains(t, strings.Fields(fipsMake(t, "print-build-tags", "WITH_FIPS=1")), "purego")
}

func TestReleaseAssetsChecksTheFIPSModuleOfABinary(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	const tagged = "\tbuild\t-tags=iam,fips,codec_json\n"
	const untagged = "\tbuild\t-tags=iam,codec_json\n"
	module := func(v string) string { return "\tbuild\tGOFIPS140=" + v + "\n" }
	for _, tc := range []struct {
		name, kind, settings string
		refused              string // the message part, "" = passes
	}{
		{"standard without a module", "standard", untagged, ""},
		{"standard with the pinned module", "standard", untagged + module(fipsModulePin+"-cd900eea"), "records the Go Cryptographic Module " + fipsModulePin},
		{"standard with the moving module", "standard", untagged + module("latest"), "records the Go Cryptographic Module latest"},
		{"standard with the fips tag", "standard", tagged, "was built with the fips tag"},
		{"fips with the pin and its hash", "fips", tagged + module(fipsModulePin+"-cd900eea"), ""},
		{"fips with the bare pin", "fips", tagged + module(fipsModulePin), ""},
		{"fips without a module", "fips", tagged, "records no Go Cryptographic Module"},
		{"fips with the moving module", "fips", tagged + module("latest"), "Module latest, not " + fipsModulePin},
		{"fips with another version", "fips", tagged + module("v1.0.0-c2097c7c"), "Module v1.0.0-c2097c7c, not " + fipsModulePin},
		{"fips with a longer version", "fips", tagged + module(fipsModulePin+"1-cd900eea"), "not " + fipsModulePin},
		{"fips with a suffix that is no hash", "fips", tagged + module(fipsModulePin+"-rc1"), "not " + fipsModulePin},
		{"fips without the fips tag", "fips", untagged + module(fipsModulePin+"-cd900eea"), "was built without the fips tag"},
		{"another kind", "other", untagged, "'other' is not standard or fips"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := filepath.Join(t.TempDir(), "version.txt")
			require.NoError(t, os.WriteFile(info, []byte("bin/platformd: go1.27.5\n\tpath\texample.com/x\n"+
				"\tbuild\t-trimpath=true\n"+tc.settings+"\tbuild\tCGO_ENABLED=0\n"), 0o600))
			cmd := exec.Command("bash", filepath.Join(root, releaseAssetsScript), "fips-module", tc.kind, info)
			// The pin is the Makefile's, not the caller's.
			cmd.Env = append(os.Environ(), "FIPS_MODULE=latest")
			out, err := cmd.CombinedOutput()
			if tc.refused == "" {
				require.NoError(t, err, "the check accepts it: %s", out)
				return
			}
			require.Error(t, err, "the check refuses it")
			require.Contains(t, string(out), tc.refused)
		})
	}
}

// The whole release check refuses a binary that holds a module: no release
// asset is a FIPS build.
func TestReleaseAssetsCheckRefusesAFIPSModuleInAStandardAsset(t *testing.T) {
	t.Parallel()
	const v = "1.2.3-alpha"
	mod := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module example.com/repro\n\ngo 1.27\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(mod, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600))
	good := filepath.Join(t.TempDir(), "good")
	goodData, err := reproBuild(mod, good, "-trimpath", "-buildvcs=false")
	require.NoError(t, err)

	pinned := filepath.Join(t.TempDir(), "pinned")
	// This build unpacks the pinned module from GOROOT into the module cache,
	// which can be read-only: it gets a cache of its own, writable so that
	// t.TempDir can remove it.
	build := exec.Command("go", "build", "-modcacherw", "-trimpath", "-buildvcs=false", "-o", pinned, ".")
	build.Dir = mod
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOFIPS140="+fipsModulePin, "GOMODCACHE="+t.TempDir())
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build: %s", out)

	server := reproServerArchive(t, v, map[string][]byte{
		"platformd":   goodData,
		"platformctl": goodData,
	})
	asset := "platformd-" + v + "-linux-amd64"
	msg, err := reproCheck(t, v, reproRelease(t, good, map[string]string{asset: pinned}, server), t.TempDir())
	require.Error(t, err, "a standard asset that holds a pinned module fails the check")
	require.Contains(t, msg, asset+" is a standard binary and records the Go Cryptographic Module "+fipsModulePin+"-")
}

// The texts say what the module is, and never that the product is certified,
// validated or compliant.
func TestFIPSTextsCarryTheOneClaim(t *testing.T) {
	root := repoRoot(t)
	join := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	for _, file := range []string{"README.md", "docs/fips/architecture.md", "docs/fips/user.md"} {
		require.Contains(t, join(readFile(t, filepath.Join(root, file))), fipsClaim, "%s carries the claim", file)
	}
	other := regexp.MustCompile(`(?i)\bFIPS([- ]140(-[23])?)?[- ](certified|validated|compliant|compliance)\b`)
	files, err := filepath.Glob(filepath.Join(root, "docs", "fips", "*.md"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	files = append(files, filepath.Join(root, "README.md"), filepath.Join(root, "docs", "README.md"),
		filepath.Join(root, "docs", "configuration", "build.md"),
		filepath.Join(root, "docs", "installer", "iso-building.md"),
		filepath.Join(root, "pkg", "initrd", "types.go"),
		filepath.Join(root, "pkg", "installer", "profiles.go"),
		filepath.Join(root, "pkg", "cli", "commands", "iso", "profile.go"))
	for _, file := range files {
		text := join(readFile(t, file))
		require.NotRegexp(t, other, text, "%s claims a certified, validated or compliant product", file)
		rest := strings.ReplaceAll(text, fipsClaim, "")
		require.NotContains(t, rest, "5581", "%s names the certificate only in the claim", file)
	}
}
