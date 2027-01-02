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
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #4059 (SPEC row web-console-switch, slice 1): one build tag, webui, puts the
// web console into platformd, and into no other program.

// webUITag is the build tag that embeds the web console.
const webUITag = "webui"

// webUIOldTag and webUIOldVariable are the tag and the Makefile variable webui
// replaced. They are put together here so that this file does not match itself.
const (
	webUIOldTag      = `platform` + `_web`
	webUIOldVariable = `WITH` + `_WEB`
)

// webUIOldName matches the two old names as whole words.
var webUIOldName = regexp.MustCompile(webUIOldTag + `\b|\b` + webUIOldVariable + `\b`)

// webUIOldNameKept are the files and directories that may still name the old
// tag: the records of past releases, the specification and the plans.
var webUIOldNameKept = []string{"CHANGELOG/", "docs/SPEC.md", "ROADMAP.md", "docs/plans/"}

// webUIOldNameElsewhere are pages that are changed separately, with the reason.
var webUIOldNameElsewhere = map[string]string{
	"docs/web/user.md": "other open work edits it",
}

func TestWebUITag_OldNameIsGone(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	scanned := 0
	for _, rel := range trackedFiles(t, root) {
		if _, separate := webUIOldNameElsewhere[rel]; separate ||
			slices.ContainsFunc(webUIOldNameKept, func(kept string) bool { return strings.HasPrefix(rel, kept) }) {
			continue
		}
		file := filepath.Join(root, rel)
		info, err := os.Lstat(file)
		if os.IsNotExist(err) {
			continue // removed in the work tree and not yet in the index
		}
		require.NoError(t, err)
		if !info.Mode().IsRegular() {
			continue
		}
		content, err := os.ReadFile(file) // #nosec G304 -- a tracked file of this repository
		require.NoError(t, err)
		scanned++
		// The expression has no fixed prefix and walks every byte, so it runs only
		// on a file that holds one of the names as plain text.
		if !bytes.Contains(content, []byte(webUIOldTag)) && !bytes.Contains(content, []byte(webUIOldVariable)) {
			continue
		}
		if at := webUIOldName.FindIndex(content); at != nil {
			t.Errorf("%s:%d names %s; the build tag is %s and the Makefile variable is WITH_WEBUI",
				rel, 1+strings.Count(string(content[:at[0]]), "\n"), content[at[0]:at[1]], webUITag)
		}
	}
	require.Positive(t, scanned, "git lists no tracked file")
}

// webUIMake runs make with the given arguments in the checkout.
func webUIMake(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"--no-print-directory"}, args...)...) // #nosec G204 -- fixed make arguments
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err, "make %s", strings.Join(args, " "))
	return string(out)
}

// webUIBuildLine matches a go build command of the Makefile: its tags and the
// program it builds.
var webUIBuildLine = regexp.MustCompile(`go build .*-tags "([^"]*)".* \./cmd/([a-z0-9-]+)$`)

// webUIPrograms maps each program a make target builds to whether its build
// carries the webui tag.
func webUIPrograms(t *testing.T, root, target, withWebUI string) map[string]bool {
	t.Helper()
	programs := map[string]bool{}
	for _, line := range strings.Split(webUIMake(t, root, "-n", target, "WITH_WEBUI="+withWebUI), "\n") {
		if !strings.Contains(line, "go build ") {
			continue
		}
		m := webUIBuildLine.FindStringSubmatch(strings.TrimSpace(line))
		require.NotNil(t, m, "make %s: a go build line this test cannot read: %s", target, line)
		programs[m[2]] = slices.Contains(strings.Fields(m[1]), webUITag)
	}
	require.Contains(t, programs, "platformd", "make %s builds no platformd", target)
	require.Contains(t, programs, "platformctl", "make %s builds no platformctl", target)
	return programs
}

func TestWebUITag_ReachesPlatformdOnly(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	for _, target := range []string{"build", "build-debug", "build-arm64", "build-arm64-debug"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			for program, tagged := range webUIPrograms(t, root, target, "1") {
				require.Equal(t, program == "platformd", tagged,
					"make %s WITH_WEBUI=1: the webui tag belongs to platformd alone, checked on %s", target, program)
			}
			for program, tagged := range webUIPrograms(t, root, target, "0") {
				require.False(t, tagged, "make %s builds %s with the webui tag without WITH_WEBUI=1", target, program)
			}
		})
	}

	t.Run("build-no-web is headless", func(t *testing.T) {
		t.Parallel()
		for program, tagged := range webUIPrograms(t, root, "build-no-web", "1") {
			require.False(t, tagged, "make build-no-web WITH_WEBUI=1 builds %s with the webui tag", program)
		}
	})

	// The lint and test targets take their tags from these variables.
	t.Run("common tag sets", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"BUILD_TAGS", "TEST_BUILD_TAGS", "GO_BUILD_TAGS_CSV"} {
			valueWith := func(withWebUI string) string {
				return webUIMake(t, root, "-s", "--eval", `_webui-print-%: ; @echo "$($*)"`,
					"_webui-print-"+name, "WITH_WEBUI="+withWebUI)
			}
			require.Equal(t, valueWith("0"), valueWith("1"), "WITH_WEBUI=1 changes %s", name)
		}
	})
}

// webUIFiles are the Go files that only one of the two builds compiles, and
// whether that is the build with the webui tag.
var webUIFiles = map[string]bool{
	"pkg/webserver/embed/embed.go":            false,
	"pkg/webserver/embed/embed_stub_test.go":  false,
	"pkg/webserver/embed/embed_web.go":        true,
	"pkg/webserver/embed/embed_web_test.go":   true,
	"pkg/webservice/console.go":               true,
	"pkg/webservice/console_headless.go":      false,
	"pkg/webservice/console_headless_test.go": false,
	"pkg/webservice/console_test.go":          true,
}

// webUISourceFiles returns the source files that go list selects in module
// under tags, relative to root.
func webUISourceFiles(t *testing.T, root, module, tags string) map[string]bool {
	t.Helper()
	const names = `{{$dir := .Dir}}` +
		`{{range .GoFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .CgoFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .CFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .HFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .SFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .TestGoFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}` +
		`{{range .XTestGoFiles}}{{$dir}}/{{.}}{{"\n"}}{{end}}`
	// -e: without a staged console the embed pattern of the webui build
	// matches nothing, which go list reports as an error of that package.
	cmd := exec.Command("go", "list", "-e", "-f", names, "./...")
	cmd.Dir = filepath.Join(root, module)
	// The go command reads the tags from GOFLAGS, where a comma separates them.
	cmd.Env = append(os.Environ(),
		"GOFLAGS="+os.Getenv("GOFLAGS")+" -tags="+strings.Join(strings.Fields(tags), ","))
	out, err := cmd.Output()
	require.NoError(t, err, "go list in %q with tags %q", module, tags)

	files := map[string]bool{}
	for _, file := range strings.Fields(string(out)) {
		rel, err := filepath.Rel(root, file)
		require.NoError(t, err)
		files[filepath.ToSlash(rel)] = true
	}
	require.NotEmpty(t, files, "go list finds no source file in %q", module)
	return files
}

// TestWebUITag_SelectsOnlyTheConsoleFiles: the two builds of platformd differ
// in the console and in nothing else, so a test of any other package holds
// for both.
func TestWebUITag_SelectsOnlyTheConsoleFiles(t *testing.T) {
	root := repoRoot(t)
	tags := strings.TrimSpace(webUIMake(t, root, "-s", "print-build-tags"))
	require.NotEmpty(t, tags)

	differs := map[string]bool{}
	for _, module := range []string{".", "sdk/go"} {
		headless := webUISourceFiles(t, root, module, tags)
		console := webUISourceFiles(t, root, module, tags+" "+webUITag)
		for file := range headless {
			if !console[file] {
				differs[file] = false
			}
		}
		for file := range console {
			if !headless[file] {
				differs[file] = true
			}
		}
	}
	require.Equal(t, webUIFiles, differs,
		"the files the webui tag selects (true) or removes (false) are the console's alone")
}
