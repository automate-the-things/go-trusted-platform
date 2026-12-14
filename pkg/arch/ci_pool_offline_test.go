package arch

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #3134: a pool job never fetches from the internet at run time. Two faults
// evicted merge groups: a pool job's toolchain build curled trivy from
// github.com (run 48545017556), and a cold module cache volume was filled
// from proxy.golang.org in the middle of a build step (run 48371281172).
//
//   - Every step of ci.yml that can run on a pool and runs
//     `make docker-build-toolchain` fails when the run handed a toolchain
//     image over (on any runner, not only a GitHub-hosted one), and pulls
//     the tools image before it builds.
//   - No Dockerfile stage the toolchain target builds runs a curl to
//     github.com: trivy and govulncheck arrive through COPY --from the tools
//     image.
//   - The module cache populate path of scripts/in-toolchain-image.sh names
//     no module proxy: it copies the module cache image, with GOPROXY=off and
//     no network.

const (
	offlineHandedOverGuard = `if [ -n "$HANDED_OVER" ]; then`
	offlinePullTools       = "scripts/ci-image-cache.sh pull tools"
	offlineToolchainBuild  = "make docker-build-toolchain"
)

// offlineHostedOnly is a hard-coded hosted runs-on: the job never reaches a
// pool. A runs-on expression (preflight's runner or runner_docker) can.
func offlineHostedOnly(n yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && !strings.Contains(n.Value, "${{") &&
		poolHostedLabel.MatchString(strings.TrimSpace(n.Value))
}

// offlineCommands is the run script without its comment lines.
func offlineCommands(run string) string {
	var b strings.Builder
	for _, l := range strings.Split(run, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

// offlineToolchainProblems lists every pool-reachable ci.yml step that runs
// `make docker-build-toolchain` without the handed-over guard or before
// pulling the tools image.
func offlineToolchainProblems(data []byte) ([]string, int, error) {
	var wf poolWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, 0, err
	}
	var problems []string
	builds := 0
	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		job := wf.Jobs[name]
		if offlineHostedOnly(job.RunsOn) {
			continue
		}
		for _, st := range job.Steps {
			cmds := offlineCommands(st.Run)
			at := strings.Index(cmds, offlineToolchainBuild)
			if at < 0 {
				continue
			}
			builds++
			where := name + ": " + st.Name
			if st.Env["HANDED_OVER"] == "" {
				problems = append(problems, where+": runs "+offlineToolchainBuild+" with no HANDED_OVER env (the run's handed-over toolchain ref)")
			}
			guard := strings.Index(cmds, offlineHandedOverGuard)
			if guard < 0 || guard > at {
				problems = append(problems, where+": runs "+offlineToolchainBuild+" without failing first, on every runner, when the run handed the image over ("+offlineHandedOverGuard+")")
			}
			pull := strings.Index(cmds, offlinePullTools)
			if pull < 0 || pull > at {
				problems = append(problems, where+": runs "+offlineToolchainBuild+" without first taking the tools image ("+offlinePullTools+")")
			}
		}
	}
	return problems, builds, nil
}

var (
	offlineFrom     = regexp.MustCompile(`(?i)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?`)
	offlineFromFlag = regexp.MustCompile(`--from=([A-Za-z0-9_.${}-]+)`)
	offlineCurlGH   = regexp.MustCompile(`(curl|wget)\b[^\n]*https://github\.com`)
)

// offlineStages splits a Dockerfile into stages: name -> body, and name ->
// the stages it builds on (its FROM, and every --from= of a COPY or a RUN
// mount). Continuation lines are joined.
func offlineStages(dockerfile string) (map[string]string, map[string][]string) {
	body := map[string]string{}
	deps := map[string][]string{}
	joined := strings.ReplaceAll(dockerfile, "\\\n", " ")
	cur := ""
	n := 0
	for _, l := range strings.Split(joined, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if m := offlineFrom.FindStringSubmatch(t); m != nil {
			cur = m[2]
			if cur == "" {
				cur = "stage-" + string(rune('0'+n))
			}
			n++
			deps[cur] = append(deps[cur], m[1])
			continue
		}
		if cur == "" {
			continue
		}
		body[cur] += t + "\n"
		for _, f := range offlineFromFlag.FindAllStringSubmatch(t, -1) {
			deps[cur] = append(deps[cur], f[1])
		}
	}
	return body, deps
}

// offlineReach is the set of stages a build of target runs: target and
// every stage it builds on, transitively. A name that is no stage (an image
// or a named build context) ends the walk.
func offlineReach(deps map[string][]string, target string) map[string]bool {
	seen := map[string]bool{}
	var walk func(string)
	walk = func(s string) {
		if seen[s] {
			return
		}
		if _, ok := deps[s]; !ok {
			return
		}
		seen[s] = true
		for _, d := range deps[s] {
			walk(d)
		}
	}
	walk(target)
	return seen
}

// offlineDockerfileProblems lists every stage the toolchain target builds
// that downloads from github.com, and a toolchain stage that does not take
// its tools through COPY --from.
func offlineDockerfileProblems(dockerfile string) []string {
	body, deps := offlineStages(dockerfile)
	if _, ok := deps["toolchain"]; !ok {
		return []string{"the Dockerfile has no toolchain stage"}
	}
	var problems []string
	reach := offlineReach(deps, "toolchain")
	names := make([]string, 0, len(reach))
	for s := range reach {
		names = append(names, s)
	}
	sort.Strings(names)
	for _, s := range names {
		if m := offlineCurlGH.FindString(body[s]); m != "" {
			problems = append(problems, "stage "+s+" (built by --target toolchain) downloads from github.com: "+m)
		}
	}
	if !regexp.MustCompile(`(?m)^COPY --from=tools /out/ `).MatchString(body["toolchain"]) {
		problems = append(problems, "the toolchain stage does not take trivy and govulncheck through COPY --from=tools /out/")
	}
	return problems
}

// offlineShellFunc returns the body of the shell function name, from its
// `name() {` line to the first line that is `}`.
func offlineShellFunc(script, name string) (string, bool) {
	start := strings.Index(script, "\n"+name+"() {\n")
	if start < 0 {
		return "", false
	}
	rest := script[start+1:]
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		return "", false
	}
	return rest[:end+2], true
}

// offlinePopulateProblems lists a module proxy, or a networked container, in
// the module cache populate path of scripts/in-toolchain-image.sh.
func offlinePopulateProblems(script string) []string {
	var problems []string
	for _, fn := range []string{"modcache_key", "modcache_volume", "modcache_image_get", "modcache_populate"} {
		b, ok := offlineShellFunc(script, fn)
		if !ok {
			problems = append(problems, "in-toolchain-image.sh has no "+fn+"()")
			continue
		}
		code := offlineCommands(b)
		for _, bad := range []string{"proxy.golang.org", "DEVCACHE_GOPROXY", "go mod download", "--network bridge"} {
			if strings.Contains(code, bad) {
				problems = append(problems, fn+"() names "+bad+": the populate path fetches from the network")
			}
		}
	}
	if b, ok := offlineShellFunc(script, "modcache_populate"); ok {
		for _, want := range []string{"GOPROXY=off", "--network none", "modcache_image_get"} {
			if !strings.Contains(b, want) {
				problems = append(problems, "modcache_populate() lacks "+want)
			}
		}
	}
	return problems
}

func TestCIPoolToolchainBuildsTakeTheHandedOverImage(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	problems, builds, err := offlineToolchainProblems(data)
	if err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	if builds == 0 {
		t.Fatal("no pool-reachable step runs make docker-build-toolchain; the check found nothing to check")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestCIPoolToolchainDockerfileDownloadsNothing(t *testing.T) {
	data, err := os.ReadFile("../../build/docker/devcontainer/Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	for _, p := range offlineDockerfileProblems(string(data)) {
		t.Error(p)
	}
}

func TestCIPoolModcachePopulateNamesNoProxy(t *testing.T) {
	data, err := os.ReadFile("../../scripts/in-toolchain-image.sh")
	if err != nil {
		t.Fatalf("read in-toolchain-image.sh: %v", err)
	}
	for _, p := range offlinePopulateProblems(string(data)) {
		t.Error(p)
	}
}

// The checks refuse the shapes main had before #3134.
func TestCIPoolOfflineChecksRefuseTheOldShapes(t *testing.T) {
	oldCI := `jobs:
  lint:
    runs-on: ${{ fromJSON(needs.preflight.outputs.runner_docker) }}
    steps:
      - name: Build the toolchain image
        env:
          HANDED_OVER: ${{ needs.preflight.outputs.toolchain_ref }}
        run: |
          # if [ -n "$HANDED_OVER" ]; then (a comment is no guard)
          if [ -n "$HANDED_OVER" ] && [ "$RUNNER_ENVIRONMENT" = github-hosted ]; then
            exit 1
          fi
          make docker-build-toolchain
  toolchain:
    runs-on: ubuntu-latest
    steps:
      - name: Build the toolchain image once
        run: make docker-build-toolchain
  integration-image:
    runs-on: ${{ fromJSON(needs.preflight.outputs.runner_docker) }}
    steps:
      - name: Take the toolchain image
        run: scripts/ci-image-cache.sh pull toolchain || make docker-build-toolchain
`
	problems, builds, err := offlineToolchainProblems([]byte(oldCI))
	if err != nil {
		t.Fatal(err)
	}
	if builds != 2 || len(problems) != 5 {
		t.Errorf("old ci.yml shape: %d builds, problems %q; want 2 pool builds and 5 problems", builds, problems)
	}

	oldDockerfile := `ARG GO_IMAGE
FROM ${GO_IMAGE} AS tools
RUN set -eu; \
    curl -fsSL --retry 12 -o /tmp/t.tgz "https://github.com/aquasecurity/trivy/releases/download/v1/t.tgz"
FROM ${GO_IMAGE} AS base-os
RUN true
FROM base-os AS toolchain
COPY --from=tools /out/ /usr/local/bin/
`
	if p := offlineDockerfileProblems(oldDockerfile); len(p) != 1 || !strings.Contains(p[0], "stage tools") {
		t.Errorf("old Dockerfile shape: problems %q; want the tools stage's curl", p)
	}
	unreached := strings.Replace(oldDockerfile, "AS tools\n", "AS tools-fetch\n", 1)
	if p := offlineDockerfileProblems(unreached); len(p) != 0 {
		t.Errorf("a curl in a stage the toolchain target does not build: problems %q; want none", p)
	}

	oldScript := `#!/usr/bin/env bash
modcache_key() {
  echo k
}
modcache_volume() {
  echo v
}
modcache_image_get() {
  :
}
modcache_populate() {
  margs=(--network bridge --env "GOPROXY=${DEVCACHE_GOPROXY:+$DEVCACHE_GOPROXY|}https://proxy.golang.org")
  fill='go mod download'
}
`
	if p := offlinePopulateProblems(oldScript); len(p) < 4 {
		t.Errorf("old in-toolchain-image.sh shape: problems %q; want the proxy, the download and the network named", p)
	}
}
