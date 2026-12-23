package arch

import (
	"os"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #3319: actions/setup-go keys its cache on the runner, the Go version and
// the hash of its dependency files, and the first job to end on a miss saves
// the entry every later run restores. Jobs that run no Go build (sdkjs,
// lint-gates, and integration and soak, whose Go is the standard-library-only
// scripts/foreignfailures) saved a ~7.5 KB entry under the go.sum key, so the
// x64 Go jobs restored an empty module cache and fetched every module from
// the WAN on each run. The shape this test holds: a Go-less job's setup-go
// sets `cache: false`; every other setup-go step keys on go.mod and go.sum
// (not the old go.sum-only key, which holds the empty entries) and is
// followed, on a hosted cache miss, by a step that loads every package's
// modules, so the entry saved is the whole module set.

// goCacheNoGoJobs are the ci.yml jobs whose setup-go must not cache.
var goCacheNoGoJobs = []string{"integration", "lint-gates", "sdkjs", "soak"}

type goCacheStep struct {
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
}

type goCacheWorkflow struct {
	Jobs map[string]struct {
		Steps []goCacheStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func goCacheProblems(data []byte, noGo []string) []string {
	var wf goCacheWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return []string{"parse: " + err.Error()}
	}
	noGoSet := map[string]bool{}
	for _, j := range noGo {
		noGoSet[j] = true
		if _, ok := wf.Jobs[j]; !ok {
			return []string{"job " + j + " is gone: update goCacheNoGoJobs"}
		}
	}
	var problems []string
	names := make([]string, 0, len(wf.Jobs))
	for n := range wf.Jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		steps := wf.Jobs[n].Steps
		for i, s := range steps {
			if !strings.HasPrefix(s.Uses, "actions/setup-go@") {
				continue
			}
			cache := strings.TrimSpace(s.With["cache"])
			if noGoSet[n] {
				if cache != "false" {
					problems = append(problems, n+": runs no Go build, so its setup-go sets `cache: false` (#3319)")
				}
				continue
			}
			if cache == "false" {
				continue
			}
			deps := strings.Fields(s.With["cache-dependency-path"])
			sort.Strings(deps)
			if strings.Join(deps, " ") != "go.mod go.sum" {
				problems = append(problems, n+": setup-go's cache-dependency-path is go.mod and go.sum, not "+strings.Join(deps, " ")+" (#3319: the go.sum-only key holds empty entries)")
			}
			if s.ID == "" {
				problems = append(problems, n+": setup-go has no id, so no step can read its cache-hit (#3319)")
				continue
			}
			filled := false
			for _, f := range steps[i+1:] {
				if strings.Contains(f.If, "steps."+s.ID+".outputs.cache-hit != 'true'") &&
					strings.Contains(f.If, "runner.environment == 'github-hosted'") &&
					strings.Contains(f.Run, "go list -e -deps -test ./...") {
					filled = true
					break
				}
			}
			if !filled {
				problems = append(problems, n+": no step fills the module cache on a hosted cache miss after setup-go (#3319)")
			}
		}
	}
	return problems
}

func TestCIGoCacheSavesTheModuleSet(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	for _, p := range goCacheProblems(data, goCacheNoGoJobs) {
		t.Error(p)
	}
}

func TestGoCacheProblems(t *testing.T) {
	const setup = "      - uses: actions/setup-go@0\n"
	const fill = "      - name: Fill\n        if: ${{ runner.environment == 'github-hosted' && steps.sg.outputs.cache-hit != 'true' }}\n        run: go list -e -deps -test ./... > /dev/null\n"
	const keyed = setup + "        id: sg\n        with:\n          cache: true\n          cache-dependency-path: |\n            go.mod\n            go.sum\n"
	cases := []struct {
		name string
		wf   string
		want string
	}{
		{"a keyed, filled Go job passes", "jobs:\n  race:\n    steps:\n" + keyed + fill, ""},
		{"a Go-less job without cache passes", "jobs:\n  sdkjs:\n    steps:\n" + setup + "        with:\n          cache: false\n", ""},
		{"a Go-less job that caches fails", "jobs:\n  sdkjs:\n    steps:\n" + setup + "        with:\n          cache: true\n", "sdkjs: runs no Go build"},
		{"the go.sum-only key fails", "jobs:\n  race:\n    steps:\n" + setup + "        id: sg\n        with:\n          cache: true\n" + fill, "race: setup-go's cache-dependency-path"},
		{"no fill step fails", "jobs:\n  race:\n    steps:\n" + keyed, "race: no step fills the module cache"},
		{"a fill step before setup-go fails", "jobs:\n  race:\n    steps:\n" + fill + keyed, "race: no step fills the module cache"},
		{"no id fails", "jobs:\n  race:\n    steps:\n" + setup + "        with:\n          cache: true\n          cache-dependency-path: go.mod go.sum\n" + fill, "race: setup-go has no id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wf := c.wf
			if !strings.Contains(wf, "  sdkjs:") {
				wf += "  sdkjs:\n    steps: []\n"
			}
			got := goCacheProblems([]byte(wf), []string{"sdkjs"})
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no problem, got %q", got)
				}
				return
			}
			if len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
				t.Fatalf("want one problem starting %q, got %q", c.want, got)
			}
		})
	}
}
