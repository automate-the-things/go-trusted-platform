package arch

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #3134: pool jobs never fetch from the internet at run time. Two merge
// groups were evicted by WAN faults in the middle of a build step: the trivy
// tarball curl of a pool toolchain build, and the proxy.golang.org download of
// a cold module cache volume. The run's hosted `toolchain` job hands over the
// toolchain image and the Go module cache by digest; a pool job pulls them or
// fails naming the ref.

const (
	// rfHandoverJob is the hosted job that hands the copies over.
	rfHandoverJob = "toolchain"
	// rfNoHandover is the conjunct that keeps a toolchain build to a run
	// with no handover (off github.com).
	rfNoHandover = "needs.toolchain.outputs.toolchain_ref == ''"
	// rfHandover is the conjunct of the step that pulls the handed-over copies.
	rfHandover = "needs.toolchain.outputs.toolchain_ref != ''"
)

type rfStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

type rfJob struct {
	RunsOn  yaml.Node         `yaml:"runs-on"`
	Needs   yaml.Node         `yaml:"needs"`
	Outputs map[string]string `yaml:"outputs"`
	Steps   []rfStep          `yaml:"steps"`
}

// rfHosted reports whether a runs-on can only name a GitHub-hosted runner: a
// plain hosted label, with no expression.
func rfHosted(n yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && !strings.Contains(n.Value, "${{") && poolHostedLabel.MatchString(n.Value)
}

func rfNeeds(n yaml.Node) map[string]bool {
	out := map[string]bool{}
	if n.Kind == yaml.ScalarNode && n.Value != "" {
		out[n.Value] = true
	}
	for _, c := range n.Content {
		out[c.Value] = true
	}
	return out
}

// rfWorkflowProblems lists every pool-reachable job that can build the
// toolchain image, or fill the module cache, with no handover guard.
func rfWorkflowProblems(data []byte) []string {
	var wf struct {
		Jobs map[string]rfJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return []string{"ci.yml: not parseable YAML: " + err.Error()}
	}
	var problems []string
	ho, ok := wf.Jobs[rfHandoverJob]
	switch {
	case !ok:
		problems = append(problems, "ci.yml: no `"+rfHandoverJob+"` job hands the toolchain copies over")
	case !rfHosted(ho.RunsOn):
		problems = append(problems, "ci.yml: job "+rfHandoverJob+": runs-on is not a GitHub-hosted label")
	default:
		for _, o := range []string{"toolchain_ref", "modcache_ref"} {
			if ho.Outputs[o] == "" {
				problems = append(problems, "ci.yml: job "+rfHandoverJob+": no output "+o)
			}
		}
	}
	names := make([]string, 0, len(wf.Jobs))
	for n := range wf.Jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		job := wf.Jobs[name]
		if name == rfHandoverJob || rfHosted(job.RunsOn) {
			continue
		}
		where := "ci.yml: job " + name
		builds, runsImage, pullsModcache := false, false, false
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "scripts/in-toolchain-image.sh") {
				runsImage = true
			}
			if strings.Contains(s.Run, "make docker-build-toolchain") {
				builds = true
				if !poolConjunct(s.If, rfNoHandover) {
					problems = append(problems, where+" step "+s.Name+": runs `make docker-build-toolchain` on a pool-reachable runner without `"+rfNoHandover+"` as a top-level conjunct of its if:")
				}
			}
			if poolConjunct(s.If, rfHandover) && strings.Contains(s.Run, `scripts/ci-image-cache.sh pull-ref "$MODCACHE_REF"`) &&
				s.Env["MODCACHE_REF"] == "${{ needs.toolchain.outputs.modcache_ref }}" {
				pullsModcache = true
			}
		}
		if !builds && !runsImage {
			continue
		}
		if !rfNeeds(job.Needs)[rfHandoverJob] {
			problems = append(problems, where+": runs the toolchain image on a pool-reachable runner without needing the `"+rfHandoverJob+"` job's handover")
		}
		if !pullsModcache {
			problems = append(problems, where+": no step pulls the handed-over module cache (`scripts/ci-image-cache.sh pull-ref \"$MODCACHE_REF\"` under `"+rfHandover+"`)")
		}
	}
	return problems
}

var (
	rfFrom     = regexp.MustCompile(`(?i)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?`)
	rfCopyFrom = regexp.MustCompile(`--from=([A-Za-z0-9_.${}:/-]+)`)
)

// rfDockerfileProblems lists every stage the target builds on (FROM,
// COPY --from, RUN --mount from=) that fetches from github.com.
func rfDockerfileProblems(data, target string) []string {
	stages := map[string]string{}
	parent := map[string]string{}
	var cur string
	for _, l := range strings.Split(data, "\n") {
		t := strings.TrimSpace(l)
		if m := rfFrom.FindStringSubmatch(t); m != nil {
			cur = m[2]
			if cur == "" {
				cur = "#final"
			}
			parent[cur] = m[1]
			continue
		}
		if cur != "" && !strings.HasPrefix(t, "#") {
			stages[cur] += t + "\n"
		}
	}
	if _, ok := parent[target]; !ok {
		return []string{"Dockerfile: no stage " + target}
	}
	var problems []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(st string) {
		if seen[st] {
			return
		}
		seen[st] = true
		body := stages[st]
		if strings.Contains(body, "https://github.com") {
			problems = append(problems, "Dockerfile: stage "+st+", which "+target+" builds on, fetches from https://github.com")
		}
		if _, ok := parent[parent[st]]; ok {
			walk(parent[st])
		}
		for _, m := range rfCopyFrom.FindAllStringSubmatch(body, -1) {
			if _, ok := parent[m[1]]; ok {
				walk(m[1])
			}
		}
	}
	walk(target)
	return problems
}

// rfFunctionBody is the body of a shell function `name() {` up to the first
// line that is a lone `}`.
func rfFunctionBody(script, name string) string {
	script = "\n" + script
	start := strings.Index(script, "\n"+name+"() {\n")
	if start < 0 {
		return ""
	}
	rest := script[start+1:]
	if end := strings.Index(rest, "\n}\n"); end >= 0 {
		return rest[:end]
	}
	return rest
}

// rfPopulateProblems: the populate path reaches no module proxy.
func rfPopulateProblems(script string) []string {
	body := rfFunctionBody(script, "modcache_populate")
	if body == "" {
		return []string{"in-toolchain-image.sh: no modcache_populate function"}
	}
	var problems []string
	for _, bad := range []string{"proxy.golang.org", "DEVCACHE_GOPROXY", "--network bridge", "go mod download"} {
		if strings.Contains(body, bad) {
			problems = append(problems, "in-toolchain-image.sh: modcache_populate contains "+bad)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "GOPROXY=") && !strings.Contains(line, "GOPROXY=off") {
			problems = append(problems, "in-toolchain-image.sh: modcache_populate sets a GOPROXY other than off: "+strings.TrimSpace(line))
		}
	}
	// A missing copy fails in CI, naming the key; only outside CI (a
	// workstation) is it built from the module proxy, by modcache_build.
	ci := strings.Index(body, `if [ -n "${CI:-}" ]; then`)
	if ci < 0 || !strings.Contains(body[ci:], "exit 1") {
		problems = append(problems, "in-toolchain-image.sh: modcache_populate does not fail in CI on a missing module cache copy")
	} else if build := strings.Index(body, "modcache_build"); build >= 0 && build < ci {
		problems = append(problems, "in-toolchain-image.sh: modcache_populate builds the module cache before its CI check")
	}
	return problems
}

func TestCIPoolNoRuntimeFetch(t *testing.T) {
	wf, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	df, err := os.ReadFile("../../build/docker/devcontainer/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	sh, err := os.ReadFile("../../scripts/in-toolchain-image.sh")
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	problems = append(problems, rfWorkflowProblems(wf)...)
	problems = append(problems, rfDockerfileProblems(string(df), "toolchain")...)
	problems = append(problems, rfPopulateProblems(string(sh))...)
	if !strings.Contains(string(df), "COPY --from=tools-bin ") {
		problems = append(problems, "Dockerfile: the toolchain stage does not copy its tools from the tools-bin context")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestCIPoolNoRuntimeFetchCheckers(t *testing.T) {
	const ho = "  toolchain:\n    runs-on: ubuntu-latest\n    outputs:\n      toolchain_ref: x\n      modcache_ref: y\n"
	const pool = "    runs-on: ${{ fromJSON(needs.preflight.outputs.runner_docker) }}\n"
	const pull = "      - name: p\n        if: ${{ " + rfHandover + " }}\n        env:\n          MODCACHE_REF: ${{ needs.toolchain.outputs.modcache_ref }}\n        run: scripts/ci-image-cache.sh pull-ref \"$MODCACHE_REF\" x\n"
	guarded := "      - name: b\n        if: ${{ " + rfNoHandover + " }}\n        run: make docker-build-toolchain\n"
	good := "jobs:\n" + ho + "  lint:\n" + pool + "    needs: [preflight, toolchain]\n    steps:\n" + pull + guarded
	if p := rfWorkflowProblems([]byte(good)); len(p) != 0 {
		t.Fatalf("guarded workflow: want no problem, got %v", p)
	}
	for _, c := range []struct{ name, body, want string }{
		{"an unguarded pool build", "jobs:\n" + ho + "  lint:\n" + pool + "    needs: [toolchain]\n    steps:\n" + pull + "      - name: b\n        run: make docker-build-toolchain\n", "step b: runs `make docker-build-toolchain`"},
		{"a build guarded under ||", "jobs:\n" + ho + "  lint:\n" + pool + "    needs: [toolchain]\n    steps:\n" + pull + "      - name: b\n        if: ${{ " + rfNoHandover + " || true }}\n        run: make docker-build-toolchain\n", "step b: runs"},
		{"the old registry-cache guard", "jobs:\n" + ho + "  lint:\n" + pool + "    needs: [toolchain]\n    steps:\n" + pull + "      - name: b\n        if: ${{ steps.tcache.outputs.hit != 'true' }}\n        run: make docker-build-toolchain\n", "step b: runs"},
		{"no handover need", "jobs:\n" + ho + "  lint:\n" + pool + "    needs: preflight\n    steps:\n" + pull + guarded, "without needing"},
		{"no module cache pull", "jobs:\n" + ho + "  vet:\n" + pool + "    needs: [toolchain]\n    steps:\n" + guarded + "      - name: v\n        run: scripts/in-toolchain-image.sh \"$TOOLCHAIN_IMAGE\" make vet\n", "no step pulls the handed-over module cache"},
		{"no handover job", "jobs:\n  lint:\n" + pool + "    steps: []\n", "no `toolchain` job"},
		{"a pool handover job", "jobs:\n  toolchain:\n" + pool + "    steps: []\n", "not a GitHub-hosted label"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := rfWorkflowProblems([]byte(c.body))
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}

	const tools = "FROM golang AS tools\nRUN curl -o t https://github.com/aquasecurity/trivy/releases/x\n"
	if p := rfDockerfileProblems(tools+"FROM debian AS toolchain\nCOPY --from=tools /out/ /usr/local/bin/\n", "toolchain"); len(p) == 0 {
		t.Fatal("a toolchain stage copying from a github.com fetch: want a problem")
	}
	if p := rfDockerfileProblems(tools+"FROM tools AS toolchain\n", "toolchain"); len(p) == 0 {
		t.Fatal("a toolchain stage built FROM a github.com fetch: want a problem")
	}
	if p := rfDockerfileProblems(tools+"FROM debian AS toolchain\nCOPY --from=tools-bin / /usr/local/bin/\nFROM tools AS integration\n", "toolchain"); len(p) != 0 {
		t.Fatalf("a fetch only another target builds on: want no problem, got %v", p)
	}

	if p := rfPopulateProblems("modcache_populate() {\n  docker run --network bridge --env GOPROXY=https://proxy.golang.org img go mod download\n}\n"); len(p) < 3 {
		t.Fatalf("a populate from the module proxy: want problems, got %v", p)
	}
	if p := rfPopulateProblems("modcache_populate() {\n  if [ -n \"${CI:-}\" ]; then exit 1; fi\n  docker run --network none --env GOPROXY=off img go mod verify\n}\n"); len(p) != 0 {
		t.Fatalf("a populate from the local copy: want no problem, got %v", p)
	}
}
