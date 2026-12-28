// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #4059 (SPEC row web-console-switch): the tag webui is the one switch of
// platformd's web console.

// oldWebTagRe matches the tag that webui replaced and its make variable. The
// names are split so that this file does not match itself.
var oldWebTagRe = regexp.MustCompile(`\b(platform` + `_web|WITH` + `_WEB)\b`)

// namesOldWebTag are the paths that may name the old tag: the history, and the
// row and the plan that record the change.
var namesOldWebTag = []string{"CHANGELOG", "docs/SPEC.md", "ROADMAP.md", "docs/plans/"}

func TestWebUITag_OldNameIsGone(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-c", "safe.directory=*", "-C", root, "ls-files", "-z", "--cached").Output()
	require.NoError(t, err, "git ls-files")
	files := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	require.Contains(t, files, "Makefile", "git lists the tree")

next:
	for _, file := range files {
		for _, allowed := range namesOldWebTag {
			if strings.HasPrefix(file, allowed) {
				continue next
			}
		}
		path := filepath.Join(root, file)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue // deleted, not yet committed
		}
		require.NoError(t, err)
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		if m := oldWebTagRe.Find(data); m != nil {
			t.Errorf("%s names %s: the console's tag is webui, set with WITH_WEBUI=1", file, m)
		}
	}
}

// goBuildTags is the tag set of each `go build` that `make -n` prints for the
// target, by the package it builds.
func goBuildTags(t *testing.T, target string, args ...string) map[string][]string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"-n", target}, args...)...)
	cmd.Dir = repoRoot(t)
	out, err := cmd.Output()
	require.NoError(t, err, "make -n %s %v", target, args)
	tagsRe := regexp.MustCompile(` -tags "([^"]*)" .* (\./cmd/\S+)$`)
	builds := map[string][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "go build ") {
			continue
		}
		m := tagsRe.FindStringSubmatch(line)
		require.NotNil(t, m, "make %s: cannot read the tags of: %s", target, line)
		builds[m[2]] = strings.Fields(m[1])
	}
	require.Contains(t, builds, "./cmd/platformd", "make -n %s builds platformd", target)
	require.Greater(t, len(builds), 1, "make -n %s builds other programs too", target)
	return builds
}

func TestWebUITag_ReachesPlatformdOnly(t *testing.T) {
	for _, target := range []string{"build", "build-debug", "build-arm64", "build-arm64-debug"} {
		for pkg, tags := range goBuildTags(t, target, "WITH_WEBUI=1") {
			if pkg == "./cmd/platformd" {
				require.Contains(t, tags, "webui", "make %s WITH_WEBUI=1 builds platformd with its console", target)
			} else {
				require.NotContains(t, tags, "webui", "make %s WITH_WEBUI=1: %s holds no console", target, pkg)
			}
		}
		for pkg, tags := range goBuildTags(t, target) {
			require.NotContains(t, tags, "webui", "make %s builds %s headless", target, pkg)
		}
	}
	for pkg, tags := range goBuildTags(t, "build-no-web", "WITH_WEBUI=1") {
		require.NotContains(t, tags, "webui", "make build-no-web builds %s headless whatever the caller sets", pkg)
	}
}
