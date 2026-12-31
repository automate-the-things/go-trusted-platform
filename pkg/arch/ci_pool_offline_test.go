package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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

// offlineBranchExits reports whether the if-branch that starts cmds runs an
// `exit` with a non-zero status before its `fi` (or `else`/`elif`).
func offlineBranchExits(cmds string) bool {
	lines := strings.Split(cmds, "\n")
	for _, l := range lines[1:] {
		t := strings.TrimSpace(l)
		switch {
		case t == "fi" || strings.HasPrefix(t, "else") || strings.HasPrefix(t, "elif "):
			return false
		case strings.HasPrefix(t, "exit ") && t != "exit 0":
			return true
		}
	}
	return false
}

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
			} else if !offlineBranchExits(cmds[guard:]) {
				problems = append(problems, where+": the "+offlineHandedOverGuard+" branch does not exit non-zero before "+offlineToolchainBuild)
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
				cur = "stage-" + strconv.Itoa(n)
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
		for _, want := range []string{"GOPROXY=off", "--network none", "modcache_image_get", offlineVerifyToolsSrc} {
			if !strings.Contains(b, want) {
				problems = append(problems, "modcache_populate() lacks "+want)
			}
		}
		// #3134 review: docker cp takes no lock, so two populates of one
		// volume serialise on the daemon-wide lock before any copy.
		code := offlineCommands(b)
		lock, cp := strings.Index(code, "modcache_lock "), strings.Index(code, "docker cp")
		if lock < 0 || cp < 0 || lock > cp {
			problems = append(problems, "modcache_populate() copies into the volume without first taking modcache_lock")
		}
	}
	if b, ok := offlineShellFunc(script, "modcache_lock"); !ok {
		problems = append(problems, "in-toolchain-image.sh has no modcache_lock()")
	} else if !strings.Contains(b, `docker create --name "$lock"`) {
		problems = append(problems, `modcache_lock() does not take the lock with docker create --name "$lock" (the daemon creates a name once)`)
	}
	return problems
}

// offlineVerifyToolsSrc is the populate's go mod verify of every
// build/tools-src module, which it copies in with the root's.
const offlineVerifyToolsSrc = `for d in build/tools-src/*/; do (cd "$d" && go mod verify); done`

// offlinePermJob is a job's permissions and steps; offlinePermWorkflow the
// workflow's default permissions and jobs.
type offlinePermJob struct {
	Permissions yaml.Node  `yaml:"permissions"`
	Steps       []poolStep `yaml:"steps"`
}

type offlinePermWorkflow struct {
	Permissions yaml.Node                 `yaml:"permissions"`
	Jobs        map[string]offlinePermJob `yaml:"jobs"`
}

// offlinePackagesRead reports whether a permissions node grants packages
// read (or write): `packages: read|write`, `read-all` or `write-all`.
func offlinePackagesRead(n yaml.Node) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "read-all" || n.Value == "write-all"
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "packages" {
				v := n.Content[i+1].Value
				return v == "read" || v == "write"
			}
		}
	}
	return false
}

// offlinePermissionProblems lists every job that pulls the tools or module
// cache image from ghcr.io without packages: read: its token would be
// refused, and a pool job would then fail with a misleading "no image".
func offlinePermissionProblems(data []byte) ([]string, int, error) {
	var wf offlinePermWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, 0, err
	}
	var problems []string
	pulls := 0
	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		job := wf.Jobs[name]
		perm := job.Permissions
		if perm.Kind == 0 {
			perm = wf.Permissions
		}
		for _, st := range job.Steps {
			cmds := offlineCommands(st.Run)
			if !strings.Contains(cmds, offlinePullTools) && !strings.Contains(cmds, "--modcache-volume") {
				continue
			}
			pulls++
			if !offlinePackagesRead(perm) {
				problems = append(problems, name+": "+st.Name+": pulls the tools or module cache image with no packages: read")
			}
		}
	}
	return problems, pulls, nil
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

// #3134 review: every job that pulls the tools or module cache image from
// ghcr.io can read packages.
func TestCIPoolJobsPullingImagesReadPackages(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	problems, pulls, err := offlinePermissionProblems(data)
	if err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	if pulls == 0 {
		t.Fatal("no ci.yml step pulls the tools or module cache image; the check found nothing to check")
	}
	for _, p := range problems {
		t.Error(p)
	}
	bad := `permissions:
  contents: read
jobs:
  lint:
    permissions:
      contents: read
    steps:
      - name: Build
        run: scripts/ci-image-cache.sh pull tools
  test:
    steps:
      - name: Fill
        run: scripts/in-toolchain-image.sh --modcache-volume img
  ok:
    permissions:
      packages: read
    steps:
      - name: Build
        run: scripts/ci-image-cache.sh pull tools
`
	if p, n, err := offlinePermissionProblems([]byte(bad)); err != nil || n != 3 || len(p) != 2 {
		t.Errorf("jobs without packages: read: %d pulls, problems %q, err %v; want 3 pulls and 2 problems", n, p, err)
	}
}

// #3134 review: on a forge (not github.com) the registry caches no tools or
// module cache image: a publish of either is a no-op that succeeds, so
// toolchain-image.yml goes on to the toolchain, and any other request misses.
func TestCIImageCacheForgeToolsAndModcache(t *testing.T) {
	script := filepath.Join(repoRoot(t), "scripts", "ci-image-cache.sh")
	for _, c := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"publish", "tools"}, true},
		{[]string{"publish", "modcache"}, true},
		{[]string{"pull", "tools"}, false},
		{[]string{"pull", "modcache"}, false},
		{[]string{"resolve", "tools"}, false},
	} {
		cmd := exec.Command("bash", append([]string{script}, c.args...)...) // #nosec G204 -- the repository's own script
		cmd.Dir = repoRoot(t)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_SERVER_URL=https://forge.example.invalid"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.ok {
			t.Errorf("ci-image-cache.sh %v on a forge: err %v, want success %v: %s", c.args, err, c.ok, out)
		}
	}
}

// #3134 review: the tools image key changes with everything that builds the
// image: the tools-fetch stage's text and GO_IMAGE (scripts/tool-pins.sh is
// hashed whole), and not with the rest of the Dockerfile.
func TestToolsImageKeyCoversItsBuild(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	df, err := os.ReadFile(filepath.Join(root, "build", "docker", "devcontainer", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	base := makeExpand(t, "TOOLS_TAG")
	if len(base) != 16 {
		t.Fatalf("TOOLS_TAG %q is not 16 hex", base)
	}
	write := func(name, body string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stage := strings.Replace(string(df), "trivy: go get attempt ${attempt} failed", "trivy: go get attempt ${attempt} failed (changed)", 1)
	if stage == string(df) {
		t.Fatal("the tools-fetch stage has no 'trivy: go get attempt' line to change")
	}
	if got := makeExpand(t, "TOOLS_TAG", "DEVCONTAINER_DOCKERFILE="+write("stage", stage)); got == base {
		t.Error("TOOLS_TAG does not change with the tools-fetch stage's text")
	}
	if got := makeExpand(t, "TOOLS_TAG", "DEVCONTAINER_DOCKERFILE="+write("tail", string(df)+"\n# a change outside the tools stages\n")); got != base {
		t.Errorf("TOOLS_TAG changes (%s, was %s) with a Dockerfile line outside the tools stages", got, base)
	}
	if got := makeExpand(t, "TOOLS_TAG", "GO_IMAGE=golang:0.0.0-test"); got == base {
		t.Error("TOOLS_TAG does not change with GO_IMAGE")
	}
}

// #3134 review: docker-build-toolchain uses a held tools image only when its
// id is the one ci-image-cache.sh pull verified, and tells a pool runner as
// ci.yml and in-toolchain-image.sh do (RUNNER_ENVIRONMENT set, not hosted).
func TestDockerBuildToolchainTrustsOnlyTheVerifiedToolsImage(t *testing.T) {
	data, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	mk := string(data)
	start := strings.Index(mk, "\ndocker-build-toolchain:\n")
	if start < 0 {
		t.Fatal("the Makefile has no docker-build-toolchain recipe")
	}
	recipe := mk[start+1:]
	if end := strings.Index(recipe, "\n\n"); end >= 0 {
		recipe = recipe[:end]
	}
	for _, want := range []string{
		`if [ -n "$${TOOLS_IMAGE_ID:-}" ]; then`,
		`docker image inspect -f '{{.Id}}' $(TOOLS_IMAGE)`,
		`[ "$$got" != "$$TOOLS_IMAGE_ID" ]`,
		`[ -n "$${RUNNER_ENVIRONMENT:-}" ] && [ "$$RUNNER_ENVIRONMENT" != github-hosted ]`,
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("docker-build-toolchain lacks %s", want)
		}
	}
	script, err := os.ReadFile("../../scripts/ci-image-cache.sh")
	if err != nil {
		t.Fatalf("read ci-image-cache.sh: %v", err)
	}
	if n := strings.Count(string(script), `note_id "$got"`); n != 2 {
		t.Errorf("ci-image-cache.sh pull writes the verified id to PULL_ID_FILE %d times; want 2 (the handed-over load and main's digest)", n)
	}
	if n := strings.Count(string(script), `has_run_image; then note_id; exit 0`); n != 4 {
		t.Errorf("ci-image-cache.sh pull takes this run's image and writes its id %d times; want 4", n)
	}
	// The run's own image, the shared tag, and a record without a digest.
	if n := strings.Count(string(script), `[ "$class" = pr ] && [ -z "${PULL_ID_FILE:-}" ]`); n != 3 {
		t.Errorf("ci-image-cache.sh pull refuses an unverified image in %d places when the caller asks for the verified id; want 3", n)
	}
}

// The #3134 review's shapes: a handed-over guard that does not exit, more
// than ten unnamed Dockerfile stages, and an unlocked populate.
func TestCIPoolOfflineChecksRefuseTheReviewShapes(t *testing.T) {
	ci := `jobs:
  lint:
    runs-on: ${{ fromJSON(needs.preflight.outputs.runner_docker) }}
    steps:
      - name: Build the toolchain image
        env:
          HANDED_OVER: ${{ needs.preflight.outputs.toolchain_ref }}
        run: |
          if [ -n "$HANDED_OVER" ]; then
            echo "handed over"
          fi
          scripts/ci-image-cache.sh pull tools
          make docker-build-toolchain
  test:
    runs-on: ${{ fromJSON(needs.preflight.outputs.runner_docker) }}
    steps:
      - name: Build the toolchain image
        env:
          HANDED_OVER: ${{ needs.preflight.outputs.toolchain_ref }}
        run: |
          if [ -n "$HANDED_OVER" ]; then
            exit 1
          fi
          scripts/ci-image-cache.sh pull tools
          make docker-build-toolchain
`
	problems, builds, err := offlineToolchainProblems([]byte(ci))
	if err != nil {
		t.Fatal(err)
	}
	if builds != 2 || len(problems) != 1 || !strings.HasPrefix(problems[0], "lint: ") || !strings.Contains(problems[0], "does not exit") {
		t.Errorf("a guard that does not exit: %d builds, problems %q; want 2 builds and 1 problem, in lint", builds, problems)
	}

	var df strings.Builder
	for i := 0; i < 12; i++ {
		df.WriteString("FROM scratch\nRUN true\n")
	}
	_, deps := offlineStages(df.String())
	for _, want := range []string{"stage-0", "stage-9", "stage-10", "stage-11"} {
		if _, ok := deps[want]; !ok {
			t.Errorf("offlineStages names the unnamed stages %v; want %s", deps, want)
		}
	}

	script := `#!/usr/bin/env bash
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
  margs=(--network none --env GOPROXY=off)
  modcache_image_get k
  docker cp a - | docker cp - b
  fill='go mod verify'
}
`
	p := offlinePopulateProblems(script)
	joined := strings.Join(p, "\n")
	for _, want := range []string{"tools-src", "without first taking modcache_lock", "no modcache_lock()"} {
		if !strings.Contains(joined, want) {
			t.Errorf("an unlocked populate that skips build/tools-src: problems %q; want one naming %q", p, want)
		}
	}
}
