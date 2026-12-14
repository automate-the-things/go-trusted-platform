package arch

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #3134: a pool CI job never fetches from the internet at run time.
//
//   - A pool runner never builds the toolchain image when the run handed one
//     over: every ci.yml step that can run on the pool and runs
//     `make docker-build-toolchain` first tests the handed-over ref
//     (`[ -n "$HANDED_OVER" ]` or `[ -n "$IMAGE_REF" ]`) on any runner, never
//     only on a GitHub-hosted one.
//   - The stages the toolchain target builds on carry no
//     `https://github.com` download: trivy and govulncheck reach it from the
//     tools image (keyed by scripts/tool-pins.sh) through the toolsbin
//     context.
//   - in-toolchain-image.sh fills a cold module cache volume on the pool from
//     main's published copy: the populate path names no proxy.golang.org.

const (
	toolchainWANTarget = "toolchain"
	toolchainWANURL    = "https://github.com"
	toolchainWANProxy  = "proxy.golang.org"
)

// toolchainWANGuards are the handed-over tests a toolchain build step makes
// before it builds.
var toolchainWANGuards = []string{`[ -n "$HANDED_OVER" ]`, `[ -n "$IMAGE_REF" ]`}

// toolchainWANHostedOnly is a guard qualified to GitHub-hosted runners, which
// lets a pool runner build over a handed-over image.
var toolchainWANHostedOnly = regexp.MustCompile(`\[ -n "\$(HANDED_OVER|IMAGE_REF)" \]\s*&&\s*\[ "\$RUNNER_ENVIRONMENT" = "?github-hosted"? \]`)

// toolchainWANPreflightRunner is a runs-on that takes its runner from a
// preflight output (runner_docker and its kin), which names the pool.
const toolchainWANPreflightRunner = "needs.preflight.outputs.runner_"

// toolchainWANPoolJob reports whether a job can run on the pool: a pool
// label in its runs-on, or a runner the preflight chooses.
func toolchainWANPoolJob(n yaml.Node, labels map[string]bool) bool {
	return poolMayRun(n, labels) || strings.Contains(n.Value, toolchainWANPreflightRunner)
}

// toolchainWANBuildProblems lists the pool-reachable steps of a workflow that
// build the toolchain image without the handed-over guard.
func toolchainWANBuildProblems(file string, data []byte, labels map[string]bool) []string {
	var wf poolWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return []string{file + ": parse: " + err.Error()}
	}
	var problems []string
	for name, job := range wf.Jobs {
		if !toolchainWANPoolJob(job.RunsOn, labels) {
			continue
		}
		for _, s := range job.Steps {
			if poolOff(s) || !strings.Contains(s.Run, ciToolchainBuild) {
				continue
			}
			where := file + ": job " + name + " step " + strings.TrimSpace(s.Name)
			build := strings.Index(s.Run, ciToolchainBuild)
			guard := -1
			for _, g := range toolchainWANGuards {
				if i := strings.Index(s.Run, g); i >= 0 && (guard < 0 || i < guard) {
					guard = i
				}
			}
			switch {
			case guard < 0 || guard > build:
				problems = append(problems, where+": runs "+ciToolchainBuild+" with no handed-over guard before it")
			case toolchainWANHostedOnly.MatchString(s.Run):
				problems = append(problems, where+": the handed-over guard applies on GitHub-hosted runners only")
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// toolchainWANStage is one Dockerfile stage: its base and its text.
type toolchainWANStage struct {
	from  string
	lines []string
}

var (
	toolchainWANFrom     = regexp.MustCompile(`(?i)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$`)
	toolchainWANCopyFrom = regexp.MustCompile(`(?i)(?:--from=|[\s,]from=)([A-Za-z0-9_.${}-]+)`)
)

// toolchainWANStages parses a Dockerfile into its named stages, its
// continuation lines joined and its comments dropped.
func toolchainWANStages(src string) map[string]*toolchainWANStage {
	stages := map[string]*toolchainWANStage{}
	var cur *toolchainWANStage
	var logical []string
	acc := ""
	for _, l := range strings.Split(src, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasSuffix(t, "\\") {
			acc += strings.TrimSuffix(t, "\\") + " "
			continue
		}
		logical = append(logical, acc+t)
		acc = ""
	}
	if acc != "" {
		logical = append(logical, acc)
	}
	for _, l := range logical {
		if m := toolchainWANFrom.FindStringSubmatch(l); m != nil {
			cur = &toolchainWANStage{from: m[1]}
			if m[2] != "" {
				stages[m[2]] = cur
			}
			continue
		}
		if cur != nil {
			cur.lines = append(cur.lines, l)
		}
	}
	return stages
}

// toolchainWANDockerfileProblems lists the github.com downloads in the stages
// the target builds on: the target, its FROM chain and every stage it copies
// or mounts from.
func toolchainWANDockerfileProblems(src, target string) []string {
	stages := toolchainWANStages(src)
	if stages[target] == nil {
		return []string{"no stage " + target}
	}
	seen := map[string]bool{}
	var problems []string
	var walk func(string)
	walk = func(name string) {
		st := stages[name]
		if st == nil || seen[name] {
			return
		}
		seen[name] = true
		walk(st.from)
		for _, l := range st.lines {
			if strings.Contains(l, toolchainWANURL) {
				problems = append(problems, "stage "+name+" (built for "+target+") downloads from "+toolchainWANURL+": "+l)
			}
			for _, m := range toolchainWANCopyFrom.FindAllStringSubmatch(l, -1) {
				walk(m[1])
			}
		}
	}
	walk(target)
	sort.Strings(problems)
	return problems
}

// toolchainWANShellFunc returns the body of a shell function `name() {` up to
// its closing `}` at column 0.
func toolchainWANShellFunc(src, name string) (string, bool) {
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, name+"() {") || strings.HasPrefix(l, name+"(){") {
			for j := i + 1; j < len(lines); j++ {
				if lines[j] == "}" {
					return strings.Join(lines[i:j+1], "\n"), true
				}
			}
			return "", false
		}
	}
	return "", false
}

// toolchainWANPopulateFuncs make up the populate path a pool runner takes.
var toolchainWANPopulateFuncs = []string{"modcache_populate", "modcache_fill_published"}

// toolchainWANPopulateProblems lists the populate path functions that are
// missing or name proxy.golang.org (comments excluded).
func toolchainWANPopulateProblems(src string) []string {
	var problems []string
	for _, f := range toolchainWANPopulateFuncs {
		body, ok := toolchainWANShellFunc(src, f)
		if !ok {
			problems = append(problems, "no function "+f)
			continue
		}
		for _, l := range strings.Split(body, "\n") {
			if t := strings.TrimSpace(l); !strings.HasPrefix(t, "#") && strings.Contains(t, toolchainWANProxy) {
				problems = append(problems, f+" names "+toolchainWANProxy+": "+t)
			}
		}
	}
	return problems
}

func TestCIPoolToolchainNeverFetchesFromTheInternet(t *testing.T) {
	labels := poolLabels(t)
	data, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	var problems []string
	problems = append(problems, toolchainWANBuildProblems("ci.yml", data, labels)...)

	df, err := os.ReadFile("../../build/docker/devcontainer/Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	problems = append(problems, toolchainWANDockerfileProblems(string(df), toolchainWANTarget)...)

	sh, err := os.ReadFile("../../scripts/" + ciToolchainRun)
	if err != nil {
		t.Fatalf("read %s: %v", ciToolchainRun, err)
	}
	problems = append(problems, toolchainWANPopulateProblems(string(sh))...)

	for _, p := range problems {
		t.Error(p)
	}
}

func TestCIPoolToolchainWANProblems(t *testing.T) {
	labels := map[string]bool{"self-hosted": true, "pool": true}
	wf := func(run string) []byte {
		return []byte("jobs:\n  lint:\n    runs-on: [self-hosted, pool]\n    steps:\n      - name: Build\n        run: |\n" +
			indent(run, "          "))
	}
	for name, tc := range map[string]struct {
		run  string
		want int
	}{
		"guarded":          {"if [ -n \"$HANDED_OVER\" ]; then\n  exit 0\nfi\nmake docker-build-toolchain\n", 0},
		"image ref":        {"pull && exit 0\nif [ -n \"$IMAGE_REF\" ]; then exit 1; fi\nmake docker-build-toolchain\n", 0},
		"unguarded":        {"make docker-build-toolchain\n", 1},
		"pull or build":    {"scripts/ci-image-cache.sh pull toolchain || make docker-build-toolchain\n", 1},
		"guard after":      {"make docker-build-toolchain\n[ -n \"$HANDED_OVER\" ]\n", 1},
		"hosted-only":      {"if [ -n \"$HANDED_OVER\" ] && [ \"$RUNNER_ENVIRONMENT\" = github-hosted ]; then exit 0; fi\nmake docker-build-toolchain\n", 1},
		"no toolchain run": {"make lint\n", 0},
	} {
		if got := toolchainWANBuildProblems("w", wf(tc.run), labels); len(got) != tc.want {
			t.Errorf("%s: got %v, want %d problems", name, got, tc.want)
		}
	}
	hosted := []byte("jobs:\n  toolchain:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make docker-build-toolchain\n")
	if got := toolchainWANBuildProblems("w", hosted, labels); len(got) != 0 {
		t.Errorf("hosted job: got %v", got)
	}
	chosen := []byte("jobs:\n  lint:\n    runs-on: ${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_docker) || 'ubuntu-latest' }}\n    steps:\n      - run: make docker-build-toolchain\n")
	if got := toolchainWANBuildProblems("w", chosen, labels); len(got) != 1 {
		t.Errorf("preflight-chosen runner: got %v, want 1 problem", got)
	}
	off := []byte("jobs:\n  lint:\n    runs-on: [self-hosted, pool]\n    steps:\n      - if: runner.environment == 'github-hosted'\n        run: make docker-build-toolchain\n")
	if got := toolchainWANBuildProblems("w", off, labels); len(got) != 0 {
		t.Errorf("hosted-only step: got %v", got)
	}

	const df = `ARG GO_IMAGE=golang
FROM ${GO_IMAGE} AS tools
RUN curl -fsSL -o /t \
    "https://github.com/x/trivy"
FROM scratch AS toolsbin
FROM ${GO_IMAGE} AS base-os
# a comment naming https://github.com is not a download
RUN apt-get install -y git
FROM base-os AS toolchain
COPY --from=toolsbin /trivy /usr/local/bin/
FROM base-os AS bad
COPY --from=tools /out/trivy /usr/local/bin/
FROM bad AS worse
`
	if got := toolchainWANDockerfileProblems(df, "toolchain"); len(got) != 0 {
		t.Errorf("toolchain: got %v", got)
	}
	if got := toolchainWANDockerfileProblems(df, "bad"); len(got) != 1 {
		t.Errorf("bad: got %v, want 1 problem", got)
	}
	if got := toolchainWANDockerfileProblems(df, "worse"); len(got) != 1 {
		t.Errorf("worse (FROM bad): got %v, want 1 problem", got)
	}
	if got := toolchainWANDockerfileProblems(df, "absent"); len(got) != 1 {
		t.Errorf("absent: got %v, want 1 problem", got)
	}

	const good = "modcache_populate() {\n  # never proxy.golang.org\n  modcache_fill_published \"$1\"\n}\nmodcache_fill_published() {\n  pull mod\n}\nmodcache_download() {\n  GOPROXY=https://proxy.golang.org\n}\n"
	if got := toolchainWANPopulateProblems(good); len(got) != 0 {
		t.Errorf("populate good: got %v", got)
	}
	const bad = "modcache_populate() {\n  GOPROXY=https://proxy.golang.org go mod download\n}\nmodcache_fill_published() {\n  :\n}\n"
	if got := toolchainWANPopulateProblems(bad); len(got) != 1 {
		t.Errorf("populate bad: got %v, want 1 problem", got)
	}
	if got := toolchainWANPopulateProblems("modcache_populate() {\n  :\n}\n"); len(got) != 1 {
		t.Errorf("populate missing fill: got %v, want 1 problem", got)
	}
}

// indent prefixes every non-empty line of s.
func indent(s, p string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if strings.TrimSpace(l) != "" {
			b.WriteString(p)
		}
		b.WriteString(l)
	}
	return b.String()
}
