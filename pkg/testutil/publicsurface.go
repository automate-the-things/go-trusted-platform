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

package testutil

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// PublicSurfaceList is the module-relative list of the public surfaces, which
// holds the freeze switch (docs/public-surface/README.md).
const PublicSurfaceList = "docs/public-surface/surfaces.yaml"

const (
	goldenSuffix   = ".golden"
	releasedSuffix = ".released" + goldenSuffix
)

// SurfaceFacts is what a golden file promises to a user of the surface.
type SurfaceFacts struct {
	// Keeps are the promises, each a name and what depends on it. A later
	// release may add one; it may not remove one or change its value.
	Keeps map[string]string
	// Demands are what a user must supply, each with the name in Keeps it
	// belongs to. A later release may drop one; it may not add one to a name
	// the last release already had.
	Demands map[string]string
}

// LineFacts reads a golden file whose every line is one promise: blank lines
// and lines that start with # promise nothing.
func LineFacts(text string) (SurfaceFacts, error) {
	facts := SurfaceFacts{Keeps: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			facts.Keeps[line] = ""
		}
	}
	return facts, nil
}

// RenderLines is the golden file LineFacts reads: lines, sorted.
func RenderLines(lines []string) []byte {
	sorted := append([]string(nil), lines...)
	sort.Strings(sorted)
	return []byte(strings.Join(sorted, "\n") + "\n")
}

// ReleasedGoldenPath is the file that holds golden as the last release had
// it: x.released.golden beside x.golden (make release-public-surface).
func ReleasedGoldenPath(golden string) string {
	return strings.TrimSuffix(golden, goldenSuffix) + releasedSuffix
}

// IsReleasedGolden reports whether name is a released golden file.
func IsReleasedGolden(name string) bool { return strings.HasSuffix(name, releasedSuffix) }

// CheckReleasedGolden fails the guard's test when the surfaces are frozen and
// a golden file of the guard breaks the one of the last release beside it.
// patterns are module-relative golden files, or globs of them. Rewriting the
// golden file does not accept a break. guard is the id in surfaces.yaml:
// pkg/arch TestPublicSurface_FreezeCoversEveryGuard looks for it here.
func CheckReleasedGolden(t testing.TB, guard string, read func(text string) (SurfaceFacts, error), patterns ...string) {
	t.Helper()
	root, err := publicSurfaceRoot()
	if err != nil {
		t.Fatal(err)
	}
	problems, err := CompareReleasedGolden(root, guard, read, patterns...)
	if err != nil {
		t.Fatalf("guard %s: %v", guard, err)
	}
	if len(problems) > 0 {
		t.Errorf("the public surfaces are frozen, and guard %s finds a break of the last release; rewriting the golden file does not accept it:\n  %s",
			guard, strings.Join(problems, "\n  "))
	}
}

// CompareReleasedGolden is CheckReleasedGolden on the module at root. It
// returns one problem for each break, and an error when the switch or a file
// cannot be read. Before the freeze it compares nothing, but still reads the
// golden files, so a guard that names none or cannot read one fails at once.
func CompareReleasedGolden(root, guard string, read func(text string) (SurfaceFacts, error), patterns ...string) ([]string, error) {
	frozen, err := surfacesFrozen(root, guard)
	if err != nil {
		return nil, err
	}
	goldens := map[string]bool{}
	for _, pattern := range patterns {
		found, err := goldenFiles(root, pattern)
		if err != nil {
			return nil, err
		}
		for _, golden := range found {
			goldens[golden] = true
		}
	}
	if len(goldens) == 0 {
		return nil, fmt.Errorf("no golden file matches %q", patterns)
	}
	var problems []string
	for _, golden := range sortedNames(goldens) {
		now, nowOK, err := readFacts(root, golden, read)
		if err != nil {
			return nil, err
		}
		if !frozen {
			if !nowOK {
				return nil, fmt.Errorf("%s is missing", golden)
			}
			continue
		}
		released := ReleasedGoldenPath(golden)
		before, beforeOK, err := readFacts(root, released, read)
		switch {
		case err != nil:
			return nil, err
		case !beforeOK:
			problems = append(problems, fmt.Sprintf("%s says frozen: true, but %s, the golden file of the last release, is missing; for a golden file added after the freeze, add a copy of it there", PublicSurfaceList, released))
		case !nowOK:
			problems = append(problems, fmt.Sprintf("%s: the last release has it (%s), and it is gone", golden, released))
		default:
			for _, p := range brokenFacts(before, now) {
				problems = append(problems, golden+": "+p)
			}
		}
	}
	return problems, nil
}

// brokenFacts names what now breaks for a user of before.
func brokenFacts(before, now SurfaceFacts) []string {
	var problems []string
	for _, name := range sortedNames(before.Keeps) {
		was := before.Keeps[name]
		is, ok := now.Keeps[name]
		switch {
		case !ok:
			problems = append(problems, strings.TrimSpace("removed: "+name+" "+was))
		case is != was:
			problems = append(problems, fmt.Sprintf("changed: %s: was %q, is %q", name, was, is))
		}
	}
	for _, name := range sortedNames(now.Demands) {
		_, demanded := before.Demands[name]
		_, known := before.Keeps[now.Demands[name]]
		if known && !demanded {
			problems = append(problems, "now demanded: "+name)
		}
	}
	return problems
}

// surfacesFrozen reads the freeze switch from the list, which must have the
// key and list the guard.
func surfacesFrozen(root, guard string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(PublicSurfaceList)))
	if err != nil {
		return false, fmt.Errorf("read the freeze switch: %w", err)
	}
	var list struct {
		Frozen *bool `yaml:"frozen"`
		Guards []struct {
			ID string `yaml:"id"`
		} `yaml:"guards"`
	}
	if err := yaml.Unmarshal(data, &list); err != nil {
		return false, fmt.Errorf("read the freeze switch: parse %s: %w", PublicSurfaceList, err)
	}
	if list.Frozen == nil {
		return false, fmt.Errorf("%s has no frozen: true or frozen: false", PublicSurfaceList)
	}
	for _, g := range list.Guards {
		if g.ID == guard {
			return *list.Frozen, nil
		}
	}
	return false, fmt.Errorf("%s lists no guard %q", PublicSurfaceList, guard)
}

// goldenFiles lists the golden files that match pattern, and each one whose
// released file matches in its place, so a deleted golden file is still seen.
func goldenFiles(root, pattern string) ([]string, error) {
	if path.Ext(pattern) != goldenSuffix {
		return nil, fmt.Errorf("%s does not name a %s file", pattern, goldenSuffix)
	}
	var found []string
	for _, p := range []string{pattern, ReleasedGoldenPath(pattern)} {
		files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, f := range files {
			rel, err := filepath.Rel(root, f)
			if err != nil {
				return nil, err
			}
			rel = filepath.ToSlash(rel)
			if base, ok := strings.CutSuffix(rel, releasedSuffix); ok {
				rel = base + goldenSuffix
			}
			found = append(found, rel)
		}
	}
	return found, nil
}

// readFacts reads one golden file; ok is false when there is none. A file
// that promises nothing is an error: it would accept every removal.
func readFacts(root, rel string, read func(text string) (SurfaceFacts, error)) (facts SurfaceFacts, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if os.IsNotExist(err) {
		return SurfaceFacts{}, false, nil
	}
	if err != nil {
		return SurfaceFacts{}, false, err
	}
	facts, err = read(string(data))
	if err != nil {
		return SurfaceFacts{}, false, fmt.Errorf("%s: %w", rel, err)
	}
	if len(facts.Keeps) == 0 {
		return SurfaceFacts{}, false, fmt.Errorf("%s lists nothing", rel)
	}
	return facts, true, nil
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// publicSurfaceRoot walks up from the test's directory to the module's
// go.mod.
func publicSurfaceRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod above the test's directory")
		}
		dir = parent
	}
}
