package arch

// Behavioural tests of ci.yml's runner selection (ci-template v1.60 to
// v1.89.0, the step `Balanced runner pool (ruling 1137)`). The run: script of
// the preflight step `id: runner` is taken from ci.yml as is and run with
// bash against fixture Actions API replies. A stub curl first on PATH serves
// the replies from files and logs every URL it is asked for, so the test
// makes no network call; jq, sort and bash are the host's. The step's
// runner and runner_docker outputs are read back from GITHUB_OUTPUT.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	selRepo     = "owner/repo"
	selAPI      = "https://api.github.invalid/repos/" + selRepo + "/actions"
	selRunID    = 1000
	selHosted   = `"ubuntu-latest"`
	selOverflow = `["self-hosted","linux","x64","bigdisk"]`
	selOverDock = `["self-hosted","linux","x64","bigdisk-docker"]`
)

// selStubCurl answers `curl ... -o FILE -w FMT URL` from $SEL_FIXTURES:
// <key>.exit makes curl fail with that exit status, <key>.code is the HTTP
// code (404 when absent) and <key>.json the body, where <key> is the URL
// with every byte outside [A-Za-z0-9] replaced by `_`.
const selStubCurl = `out= url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o|-w|-H|--max-time) [ "$1" = -o ] && out=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
printf '%s\n' "$url" >> "$SEL_FIXTURES/calls.log"
key=${url//[^A-Za-z0-9]/_}
if [ -f "$SEL_FIXTURES/$key.exit" ]; then exit "$(< "$SEL_FIXTURES/$key.exit")"; fi
code=404
[ -f "$SEL_FIXTURES/$key.code" ] && code=$(< "$SEL_FIXTURES/$key.code")
if [ -f "$SEL_FIXTURES/$key.json" ]; then cp "$SEL_FIXTURES/$key.json" "$out"; else printf '{"message":"Not Found"}' > "$out"; fi
printf '%s' "$code"
`

// selStubGh fails any gh call: the step must not use one.
const selStubGh = `printf 'gh %s\n' "$*" >> "$SEL_FIXTURES/calls.log"; exit 99
`

var selKeyRe = regexp.MustCompile(`[^A-Za-z0-9]`)

// selJob is one job of the fixture: its run, status, runner labels and how
// long ago it was created.
type selJob struct {
	run    int
	status string
	labels []string
	age    time.Duration
}

// selReply is one fixture API reply.
type selReply struct {
	code int    // HTTP code; 0 with exit set means curl fails
	exit int    // curl's exit status, when it fails
	body string // the JSON body
}

var (
	selUbuntu     = []string{"ubuntu-latest"}
	selSelfHosted = []string{"self-hosted", "linux", "x64", "bigdisk"}
	selDocker     = []string{"self-hosted", "linux", "x64", "bigdisk-docker"}
)

// selJobs returns n jobs of run with the given status and labels, created
// age ago.
func selJobs(n, run int, status string, labels []string, age time.Duration) []selJob {
	out := make([]selJob, n)
	for i := range out {
		out[i] = selJob{run: run, status: status, labels: labels, age: age}
	}
	return out
}

// selPage is the URL of page p of a listing.
func selPage(listing string, p int) string {
	return fmt.Sprintf("%s&per_page=100&page=%d", listing, p)
}

// selPaged adds the 100-item pages of items under key at listing to replies.
func selPaged(replies map[string]selReply, listing, key string, items []any) {
	p := 1
	for {
		end := min(len(items), p*100)
		page := items[(p-1)*100 : end]
		if page == nil {
			page = []any{}
		}
		b, _ := json.Marshal(map[string]any{"total_count": len(items), key: page})
		replies[selPage(listing, p)] = selReply{code: 200, body: string(b)}
		if end >= len(items) {
			return
		}
		p++
	}
}

// selFixture builds the API replies for jobs: a run is listed as
// in_progress when any of its jobs is, else as queued; each run's jobs are
// listed with filter=latest, 100 to a page.
func selFixture(jobs []selJob) map[string]selReply {
	now := time.Now().UTC().Truncate(time.Second)
	byRun := map[int][]any{}
	running := map[int]bool{}
	for i, j := range jobs {
		byRun[j.run] = append(byRun[j.run], map[string]any{
			"id":         i + 1,
			"run_id":     j.run,
			"status":     j.status,
			"labels":     j.labels,
			"created_at": now.Add(-j.age).Format("2006-01-02T15:04:05Z"),
		})
		running[j.run] = running[j.run] || j.status == "in_progress"
	}
	runs := map[string][]any{"queued": {}, "in_progress": {}}
	ids := make([]int, 0, len(byRun))
	for id := range byRun {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	replies := map[string]selReply{}
	for _, id := range ids {
		st := "queued"
		if running[id] {
			st = "in_progress"
		}
		runs[st] = append(runs[st], map[string]any{"id": id, "status": st})
		selPaged(replies, fmt.Sprintf("%s/runs/%d/jobs?filter=latest", selAPI, id), "jobs", byRun[id])
	}
	for st, list := range runs {
		selPaged(replies, selAPI+"/runs?status="+st, "workflow_runs", list)
	}
	return replies
}

// selStep is the selection step of ci.yml: its run: script and env keys.
type selStep struct {
	run string
	env []string
}

// readSelStep extracts the preflight step `id: runner` from ci.yml.
func readSelStep(t *testing.T, body []byte) selStep {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		t.Fatalf("ci.yml does not parse: %s", errString(err))
	}
	steps := mapValue(mapValue(mapValue(doc.Content[0], "jobs"), "preflight"), "steps")
	if steps == nil {
		t.Fatal("ci.yml has no preflight steps")
	}
	for _, s := range steps.Content {
		if id := mapValue(s, "id"); id == nil || id.Value != "runner" {
			continue
		}
		var st selStep
		if r := mapValue(s, "run"); r != nil {
			st.run = r.Value
		}
		if env := mapValue(s, "env"); env != nil {
			for i := 0; i < len(env.Content); i += 2 {
				st.env = append(st.env, env.Content[i].Value)
			}
		}
		if st.run == "" {
			t.Fatal("the preflight step id: runner has no run: script")
		}
		return st
	}
	t.Fatal("ci.yml's preflight has no step with id: runner")
	return selStep{}
}

// selResult is what one run of the step left behind.
type selResult struct {
	rc            int
	stdout        string
	runner        string
	runnerDocker  string
	calls         []string
	outputEntries int
}

// selEnv is the step env of a case; the keys match the step's env: block.
// vars overrides the repository variables HS, C1 and C2 (12, 4 and 4),
// RUN_D (1, this run's bigdisk-docker jobs), POOL (`balanced`, so the
// counted selection runs; v1.86.1: `hosted` and `self-hosted` make no count
// and any other value fails the step), ML and MLD (empty: no v1.63 main-only labels), QL
// (empty: no v1.67 queue runner label) and PL (empty: no v1.88.0 pull
// request and push runner label).
// unset leaves those keys out of the env altogether, as an unset repository
// variable would on a runner that drops empty values.
type selEnv struct {
	server, event, headRepo, ref string
	vars                         map[string]string
	unset                        []string
	// private: the repository is private (PRIVATE=true); the default is a
	// public repository, PRIVATE=false (v1.62 overflow applies).
	private bool
}

// runSel runs script with the fixture replies and env and returns its result.
func runSel(t *testing.T, script string, replies map[string]selReply, e selEnv) selResult {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required: %v", err)
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatalf("jq is required (the step runs it): %v", err)
	}
	dir := t.TempDir()
	fix, bin, tmp := filepath.Join(dir, "fix"), filepath.Join(dir, "bin"), filepath.Join(dir, "tmp")
	for _, d := range []string{fix, bin, tmp} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, s string, mode os.FileMode) {
		if err := writeExecutable(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "curl"), "#!"+bash+"\n"+selStubCurl, 0o755)
	write(filepath.Join(bin, "gh"), "#!"+bash+"\n"+selStubGh, 0o755)
	for url, r := range replies {
		key := filepath.Join(fix, selKeyRe.ReplaceAllString(url, "_"))
		if r.exit != 0 {
			write(key+".exit", fmt.Sprint(r.exit), 0o644)
			continue
		}
		write(key+".code", fmt.Sprint(r.code), 0o644)
		write(key+".json", r.body, 0o644)
	}
	write(filepath.Join(fix, "calls.log"), "", 0o644)
	output := filepath.Join(dir, "github_output")
	write(output, "", 0o644)
	stepFile := filepath.Join(dir, "step.sh")
	write(stepFile, script, 0o644)

	// GitHub's default shell for run: on Linux.
	cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", stepFile)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + dir,
		"SEL_FIXTURES=" + fix,
		"RUNNER_TEMP=" + tmp,
		"GITHUB_OUTPUT=" + output,
		"SERVER=" + e.server,
		"API=" + selAPI,
		"RUN_ID=" + fmt.Sprint(selRunID),
		"JOB_TOKEN=fixture-token",
		"REPO=" + selRepo,
		"HEAD_REPO=" + e.headRepo,
		"EVENT=" + e.event,
		"REF=" + e.ref,
		"PRIVATE=" + fmt.Sprint(e.private),
		"OW=90",
	}
	for k, v := range map[string]string{"HS": "12", "C1": "4", "C2": "4", "RUN_D": "1", "POOL": "balanced", "ML": "", "MLD": "", "QL": "", "PL": ""} {
		if slices.Contains(e.unset, k) {
			continue
		}
		if o, ok := e.vars[k]; ok {
			v = o
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	res := selResult{stdout: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		res.rc = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run the step: %v", err)
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		if line == "" {
			continue
		}
		res.outputEntries++
		switch k, v, _ := strings.Cut(line, "="); k {
		case "runner":
			res.runner = v
		case "runner_docker":
			res.runnerDocker = v
		}
	}
	calls, err := os.ReadFile(filepath.Join(fix, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	res.calls = strings.Fields(string(calls))
	return res
}

// TestRunnerSelectionStepEnv pins the env the step reads to the env this
// test sets, so a new input of the script is not left at its zero value, and
// the limits to the repository variables the Infra Department sets.
func TestRunnerSelectionStepEnv(t *testing.T) {
	got := readSelStep(t, readCI(t)).env
	sort.Strings(got)
	want := []string{"API", "C1", "C2", "EVENT", "HEAD_REPO", "HS", "JOB_TOKEN", "ML", "MLD", "OW", "PL", "POOL", "PRIVATE", "QL", "REF", "REPO", "RUN_D", "RUN_ID", "SERVER"}
	if !slices.Equal(got, want) {
		t.Fatalf("the selection step's env keys are %v; this test sets %v", got, want)
	}
	body := string(readCI(t))
	for _, v := range []string{"HS: ${{ vars.CI_HOSTED_SHARE }}", "C1: ${{ vars.CI_SELF_HOSTED_BIGDISK }}", "C2: ${{ vars.CI_SELF_HOSTED_BIGDISK_DOCKER }}", "PRIVATE: ${{ github.event.repository.private }}", "OW: 90",
		// ci-template v1.85.2 (this run's bigdisk-docker jobs, measured).
		"RUN_D: 12   # v1.85.2 CUSTOMIZE (go-trusted-platform)",
		// ci-template v1.64 (the hosted default) and v1.63 (main-only labels).
		"POOL: ${{ vars.CI_RUNNER_POOL }}", "ML: ${{ vars.CI_MAIN_RUNNER_LABEL }}", "MLD: ${{ vars.CI_MAIN_RUNNER_LABEL_DOCKER }}",
		// ci-template v1.67 (the queue runner label).
		"QL: ${{ vars.CI_QUEUE_RUNNER_LABEL }}",
		// ci-template v1.88.0 (the pull request and push runner label).
		"PL: ${{ vars.CI_PR_RUNNER_LABEL }}"} {
		if !strings.Contains(body, v) {
			t.Errorf("the selection step does not read %q", v)
		}
	}
}

// TestRunnerSelectionScript runs the real selection script against each
// fixture and checks the pool it picks. v1.86.1 (owner order 12-11, ruling
// 1959): CI_RUNNER_POOL `hosted` is hosted with no call, `self-hosted` the
// pools with no call (a fork and a refused event stay hosted), any other
// value fails the step with an ::error:: and no output. Under `balanced`: a
// push to main with both main-only labels set, those labels with no call
// (v1.63); else, with HS=12, C1=C2=4 and RUN_D=1 (each required: unset or 0
// fails the step), hosted first; one pool full, the other; both full, fewer
// queued, a tie to the self-hosted pool; a self-hosted backlog sends the run
// hosted, a hosted backlog at the share with the pools under their caps
// self-hosted. v1.89.0: a merge_group run with a valid queue label takes the
// queue units first and hosted only as their overflow.
func TestRunnerSelectionScript(t *testing.T) {
	t.Parallel()
	script := readSelStep(t, readCI(t)).run
	const (
		hosted   = "hosted"
		selfPool = "self-hosted"
		main     = "refs/heads/main"
		prRef    = "refs/pull/1/merge"
		forkNote = "head repository is not this repository (a fork)"
		refused  = "only a push to refs/heads/main, a pull request from this repository or a merge queue run may reach a self-hosted runner"
		poolErr  = "is not hosted, self-hosted or balanced"
		hostNote = "CI_RUNNER_POOL=hosted; every job of this run takes the GitHub-hosted default"
		selfNote = "CI_RUNNER_POOL=self-hosted; this run's jobs run on the self-hosted pools"
		hfNote   = "hosted first (ruling 1914)"
		v163Note = "this run's jobs run on the main-only runners"
		mainPool = `["self-hosted","linux","x64","main-pool"]`
		mainDock = `["self-hosted","linux","x64","main-pool-docker"]`
		queueRef = "refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567"
		qNote    = "runs only on a runner with its pool label and the queue runner label merge-queue from CI_QUEUE_RUNNER_LABEL (ci-template v1.82)"
		qPool    = `["self-hosted","linux","x64","bigdisk","merge-queue"]`
		qDock    = `["self-hosted","linux","x64","bigdisk-docker","merge-queue"]`
		pNote    = "every self-hosted job of this run runs only on a runner with its pool label and the label pr-tier from CI_PR_RUNNER_LABEL, which no merge queue runner carries (ci-template v1.88.0)"
		prPool   = `["self-hosted","linux","x64","bigdisk","pr-tier"]`
		prDock   = `["self-hosted","linux","x64","bigdisk-docker","pr-tier"]`
		mfNote   = "merge queue units first (v1.89.0)"
		moNote   = "merge queue overflow (v1.89.0)"
	)
	gh := func(event, ref, headRepo string) selEnv {
		return selEnv{server: "https://github.com", event: event, ref: ref, headRepo: headRepo}
	}
	push := gh("push", main, "")
	private := push
	private.private = true
	vars := func(k, v string) selEnv { e := push; e.vars = map[string]string{k: v}; return e }
	// with returns e with the repository variables kv (key, value, ...) set.
	with := func(e selEnv, kv ...string) selEnv {
		m := map[string]string{}
		for k, v := range e.vars {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		e.vars = m
		return e
	}
	poolUnset := push
	poolUnset.unset = []string{"POOL"}
	mainLabels := with(push, "ML", "main-pool", "MLD", "main-pool-docker")
	h := func(n int, st string) []selJob { return selJobs(n, 7, st, selUbuntu, time.Minute) }
	s1 := func(n int, st string) []selJob { return selJobs(n, 8, st, selSelfHosted, time.Minute) }
	s2 := func(n int, st string) []selJob { return selJobs(n, 8, st, selDocker, time.Minute) }
	self := selJobs(1, selRunID, "in_progress", selSelfHosted, 5*time.Second) // this preflight job
	hostedFull := slices.Concat(self, h(12, "in_progress"))
	// v1.89.0: a merge_group run with the queue label, and the labels of the
	// jobs of another such run.
	queue := with(gh("merge_group", queueRef, ""), "QL", "merge-queue")
	queueSelf := append(slices.Clone(selSelfHosted), "merge-queue")
	queueDocker := append(slices.Clone(selDocker), "merge-queue")
	// 150 jobs of one run: the 12 in progress on the second page, so only a
	// complete read sees the hosted pool full.
	paged := slices.Concat(self, s1(1, "in_progress"), selJobs(138, 9, "completed", selUbuntu, time.Hour), selJobs(12, 9, "in_progress", selUbuntu, time.Minute))
	jobsURL := func(run, page int) string {
		return selPage(fmt.Sprintf("%s/runs/%d/jobs?filter=latest", selAPI, run), page)
	}
	runsURL := func(st string, page int) string { return selPage(selAPI+"/runs?status="+st, page) }

	for _, c := range []struct {
		name    string
		env     selEnv
		jobs    []selJob
		break_  func(map[string]selReply)
		want    string
		labels  [2]string // runner, runner_docker when want is neither pool (v1.63)
		warning bool      // a ::warning names why there is no count
		notice  string    // a ::notice line contains it
		noCalls bool      // the step must not call the API
		notCall string    // no called URL contains it
		fail    string    // v1.86.1: the step exits 1 with no output and an ::error:: containing it
	}{
		// v1.86.1 (owner order 12-11, ruling 1959): CI_RUNNER_POOL is
		// hosted, self-hosted or balanced; any other value, unset or empty
		// included, fails the step with no output and no call (v1.64 made it
		// hosted), on every event.
		{name: "CI_RUNNER_POOL unset: the step fails, no call", env: poolUnset, jobs: hostedFull, fail: "CI_RUNNER_POOL='' " + poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL empty: the step fails, no call", env: vars("POOL", ""), jobs: hostedFull, fail: poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL Balanced: the step fails, no call", env: vars("POOL", "Balanced"), jobs: hostedFull, fail: "CI_RUNNER_POOL='Balanced' " + poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL selfhosted: the step fails, no call", env: vars("POOL", "selfhosted"), jobs: hostedFull, fail: poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL with a trailing space: the step fails, no call", env: vars("POOL", "hosted "), jobs: hostedFull, fail: "CI_RUNNER_POOL='hosted?' " + poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL empty, both main labels set: the step fails, no call", env: with(mainLabels, "POOL", ""), jobs: hostedFull, fail: poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL unset, a same-repository pull request: the step fails, no call", env: func() selEnv { e := gh("pull_request", prRef, selRepo); e.unset = []string{"POOL"}; return e }(), jobs: hostedFull, fail: poolErr, noCalls: true},
		{name: "CI_RUNNER_POOL invalid, a fork's pull request: the step fails too", env: with(gh("pull_request", prRef, "someone/repo"), "POOL", "x"), jobs: hostedFull, fail: poolErr, noCalls: true},
		// hosted: every job hosted, no call, whatever the use, the caps unread.
		{name: "hosted, a push to main where balanced picks self-hosted: hosted, no call", env: vars("POOL", "hosted"), jobs: hostedFull, want: hosted, notice: hostNote, noCalls: true},
		{name: "hosted, a same-repository pull request: hosted, no call", env: with(gh("pull_request", prRef, selRepo), "POOL", "hosted"), jobs: hostedFull, want: hosted, notice: hostNote, noCalls: true},
		{name: "hosted, a merge_group run with the queue label: hosted, no label, no call", env: with(gh("merge_group", queueRef, ""), "POOL", "hosted", "QL", "merge-queue"), jobs: hostedFull, want: hosted, notice: hostNote, noCalls: true},
		{name: "hosted, the caps and share unset: hosted, no warning", env: with(push, "POOL", "hosted", "HS", "", "C1", "", "C2", ""), jobs: hostedFull, want: hosted, notice: hostNote, noCalls: true},
		{name: "hosted, a push to main with both main labels: hosted, the labels unread", env: with(mainLabels, "POOL", "hosted"), jobs: hostedFull, want: hosted, notice: hostNote, noCalls: true},
		// self-hosted: every job on the pools, no call, the caps unread; a
		// fork and a refused event stay hosted; the queue and main labels apply.
		{name: "self-hosted, a push to main where balanced picks hosted: the pools, no call", env: vars("POOL", "self-hosted"), jobs: slices.Concat(self, s1(4, "in_progress"), s2(4, "in_progress")), want: selfPool, notice: selfNote, noCalls: true},
		{name: "self-hosted, a same-repository pull request: the pools, no call", env: with(gh("pull_request", prRef, selRepo), "POOL", "self-hosted"), jobs: self, want: selfPool, notice: selfNote, noCalls: true},
		{name: "self-hosted, the caps and share unset: the pools, no warning", env: with(push, "POOL", "self-hosted", "HS", "", "C1", "", "C2", ""), jobs: self, want: selfPool, notice: selfNote, noCalls: true},
		{name: "self-hosted, a merge_group run with the queue label: the queue lists", env: with(gh("merge_group", queueRef, ""), "POOL", "self-hosted", "QL", "merge-queue"), jobs: self, labels: [2]string{qPool, qDock}, notice: qNote, noCalls: true},
		{name: "self-hosted, a push to main with both main labels: the main-only lists", env: with(mainLabels, "POOL", "self-hosted"), jobs: self, labels: [2]string{mainPool, mainDock}, notice: v163Note, noCalls: true},
		{name: "self-hosted, a fork's pull request: hosted, no call", env: with(gh("pull_request", prRef, "someone/repo"), "POOL", "self-hosted"), jobs: self, want: hosted, notice: forkNote, noCalls: true},
		{name: "self-hosted, a schedule run: hosted, no call", env: with(gh("schedule", main, ""), "POOL", "self-hosted"), jobs: self, want: hosted, notice: refused, noCalls: true},
		{name: "self-hosted off github.com: no selection, no call", env: selEnv{server: "https://gitea.example", event: "push", ref: main, vars: map[string]string{"POOL": "self-hosted"}}, jobs: self, want: hosted, noCalls: true},
		// v1.66 (owner item 393 a): a merge_group run on its queue ref is
		// balanced like a same-repository pull request and never takes the
		// main-only labels; off a queue ref it stays hosted with no call.
		{name: "CI_RUNNER_POOL=balanced, a merge_group run on its queue ref: balanced", env: gh("merge_group", "refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567", ""), jobs: hostedFull, want: selfPool},
		{name: "a merge_group run ignores the main labels", env: with(gh("merge_group", "refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567", ""), "ML", "main-pool", "MLD", "main-pool-docker"), jobs: hostedFull, want: selfPool},
		{name: "a merge_group run off a queue ref: hosted by the event allow-list", env: gh("merge_group", main, ""), jobs: hostedFull, want: hosted, notice: "not a merge queue ref", noCalls: true},
		// v1.63: a push to main with both main-only labels valid takes them,
		// with no count; one unset balances silently, one invalid with a
		// ::warning; no other event reads them.
		{name: "a push to main with both main labels", env: mainLabels, jobs: hostedFull, labels: [2]string{mainPool, mainDock}, notice: v163Note, noCalls: true},
		{name: "a push to main with one main label unset", env: with(push, "ML", "main-pool"), jobs: hostedFull, want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "a push to main with an invalid main label", env: with(mainLabels, "MLD", "Main_Pool"), jobs: hostedFull, want: selfPool, warning: true, notice: "the hosted pool is full (12 of 12)"},
		{name: "a same-repository pull request ignores the main labels", env: with(gh("pull_request", prRef, selRepo), "ML", "main-pool", "MLD", "main-pool-docker"), jobs: hostedFull, want: selfPool},
		{name: "a push to another branch ignores the main labels", env: with(gh("push", "refs/heads/topic", ""), "ML", "main-pool", "MLD", "main-pool-docker"), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		// v1.82 to v1.89.0 (part Q): on a merge_group run CI_QUEUE_RUNNER_LABEL is
		// appended to every self-hosted list, beside the pool label (v1.68
		// replaced the pool label); a push to main, a pull request, a hosted
		// pick, an unset or an invalid value change nothing.
		{name: "Q a merge_group run with the queue label", env: with(gh("merge_group", queueRef, ""), "QL", "merge-queue"), jobs: hostedFull, labels: [2]string{qPool, qDock}, notice: qNote},
		{name: "Q a push to main ignores the queue label", env: with(push, "QL", "merge-queue"), jobs: hostedFull, want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "Q a push to main on the main-only labels ignores the queue label", env: with(mainLabels, "QL", "merge-queue"), jobs: hostedFull, labels: [2]string{mainPool, mainDock}, notice: v163Note, noCalls: true},
		{name: "Q a same-repository pull request ignores the queue label", env: with(gh("pull_request", prRef, selRepo), "QL", "merge-queue"), jobs: hostedFull, want: selfPool},
		{name: "Q a hosted pick ignores the queue label", env: with(push, "QL", "merge-queue"), jobs: slices.Concat(self, h(1, "in_progress"), s1(1, "in_progress")), want: hosted},
		{name: "Q CI_RUNNER_POOL unset with the queue label: the step fails, no label", env: with(poolUnset, "QL", "merge-queue"), jobs: hostedFull, fail: poolErr, noCalls: true},
		{name: "Q an invalid queue label adds nothing, with a warning", env: with(gh("merge_group", queueRef, ""), "QL", "Merge_Queue"), jobs: hostedFull, want: selfPool, warning: true},
		// v1.88.0 (part P): on a pull request and on a push to main
		// CI_PR_RUNNER_LABEL is appended to every self-hosted list, beside
		// the pool label; a merge_group run, a hosted pick, the main-only
		// lists, an unset or an invalid value never take it.
		{name: "P1 a same-repository pull request with both labels", env: with(gh("pull_request", prRef, selRepo), "PL", "pr-tier", "QL", "merge-queue"), jobs: hostedFull, labels: [2]string{prPool, prDock}, notice: "a pull_request run; " + pNote},
		{name: "P2 a push to main with both labels", env: with(push, "PL", "pr-tier", "QL", "merge-queue"), jobs: hostedFull, labels: [2]string{prPool, prDock}, notice: "a push run; " + pNote},
		{name: "P3 a merge_group run with both labels: the queue lists", env: with(gh("merge_group", queueRef, ""), "PL", "pr-tier", "QL", "merge-queue"), jobs: hostedFull, labels: [2]string{qPool, qDock}, notice: qNote},
		{name: "P4 a merge_group run with the pull request label only", env: with(gh("merge_group", queueRef, ""), "PL", "pr-tier"), jobs: hostedFull, want: selfPool},
		{name: "P5 a same-repository pull request with the label empty", env: with(gh("pull_request", prRef, selRepo), "PL", ""), jobs: hostedFull, want: selfPool},
		{name: "P5 a push to main with the label empty", env: with(push, "PL", ""), jobs: hostedFull, want: selfPool},
		{name: "P6 an invalid label adds nothing, with a warning", env: with(gh("pull_request", prRef, selRepo), "PL", `bad","x`), jobs: hostedFull, want: selfPool, warning: true},
		{name: "P7 a push to main on the main-only labels ignores the label", env: with(mainLabels, "PL", "pr-tier"), jobs: hostedFull, labels: [2]string{mainPool, mainDock}, notice: v163Note, noCalls: true},
		{name: "P8 a fork's pull request: hosted, no call", env: with(gh("pull_request", prRef, "someone/repo"), "PL", "pr-tier"), jobs: hostedFull, want: hosted, notice: forkNote, noCalls: true},
		{name: "P9 a pull request with a hosted pick ignores the label", env: with(gh("pull_request", prRef, selRepo), "PL", "pr-tier"), jobs: self, want: hosted},
		{name: "P10 self-hosted, a same-repository pull request: the labelled lists, no call", env: with(gh("pull_request", prRef, selRepo), "POOL", "self-hosted", "PL", "pr-tier"), jobs: self, labels: [2]string{prPool, prDock}, notice: "a pull_request run; " + pNote, noCalls: true},
		// v1.89.0 (part M): a merge_group run with the queue label takes the
		// queue units first, whatever the jobs of other events do. Hosted is
		// the overflow: a job that asks for the queue label waited past OW
		// (90s) and longer than the oldest queued hosted job.
		{name: "M1 nothing runs anywhere: the queue lists", env: queue, jobs: self, labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M2 both self-hosted limits reached by other events: the queue lists", env: queue, jobs: slices.Concat(self, s1(4, "in_progress"), s2(4, "in_progress"), s1(3, "queued"), s2(3, "queued")), labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M3 a pool job without the queue label queued 900s: the queue lists", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "queued", selSelfHosted, 900*time.Second)), labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M4 a bigdisk-docker job with the queue label queued 900s: hosted", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "queued", queueDocker, 900*time.Second)), want: hosted, notice: moNote},
		{name: "M4b a bigdisk job with the queue label queued 900s: hosted", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "queued", queueSelf, 900*time.Second)), want: hosted, notice: moNote},
		{name: "M5 a job with the queue label queued 30s: the queue lists", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "queued", queueSelf, 30*time.Second)), labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M6 a hosted job queued longer than the queue label's: the queue lists", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "queued", queueSelf, 900*time.Second), selJobs(1, 7, "queued", selUbuntu, 7200*time.Second)), labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M7 a job with the queue label in progress for 9000s: the queue lists", env: queue, jobs: slices.Concat(self, selJobs(1, 8, "in_progress", queueSelf, 9000*time.Second)), labels: [2]string{qPool, qDock}, notice: mfNote},
		{name: "M8 the queue label unset, hosted below its share: hosted", env: gh("merge_group", queueRef, ""), jobs: self, want: hosted, notice: hfNote},
		{name: "M9 a same-repository pull request, hosted below its share: hosted", env: with(gh("pull_request", prRef, selRepo), "QL", "merge-queue"), jobs: self, want: hosted, notice: hfNote},
		{name: "M10 CI_RUNNER_POOL=hosted: hosted, no call", env: with(queue, "POOL", "hosted"), jobs: self, want: hosted, notice: hostNote, noCalls: true},
		{name: "M11 an invalid queue label, hosted below its share: hosted, with a warning", env: with(queue, "QL", "Merge_Queue"), jobs: self, want: hosted, warning: true, notice: hfNote},
		// Both pools below their limit: hosted first (v1.85.2, ruling 1914;
		// the v1.54 use ratio picked the less-used pool, a tie self-hosted).
		{name: "an idle repository: hosted first", env: push, jobs: self, want: hosted, notice: hfNote + ": hosted 0/12, bigdisk 0/4, bigdisk-docker 0/4"},
		{name: "hosted busier, below its share: hosted first", env: push, jobs: slices.Concat(self, h(3, "in_progress")), want: hosted, notice: hfNote + ": hosted 3/12"},
		{name: "equal use: hosted first", env: push, jobs: slices.Concat(self, h(3, "in_progress"), s1(1, "in_progress")), want: hosted, notice: hfNote + ": hosted 3/12, bigdisk 1/4"},
		{name: "the self-hosted pool busier", env: push, jobs: slices.Concat(self, h(1, "in_progress"), s1(1, "in_progress")), want: hosted},
		{name: "bigdisk-docker above hosted use", env: push, jobs: slices.Concat(self, h(6, "in_progress"), s2(3, "in_progress")), want: hosted},
		{name: "a queued self-hosted job marks the pools full", env: push, jobs: slices.Concat(self, h(1, "in_progress"), s1(1, "queued")), want: hosted, notice: "the self-hosted pool is full"},
		{name: "RUN_D counts against C2: 1 + 4 of 4 fills the pools", env: with(push, "RUN_D", "4"), jobs: slices.Concat(hostedFull, s2(1, "in_progress")), want: selfPool, notice: "both pools full: hosted 0 queued, self-hosted 0 queued"},
		{name: "RUN_D counts against C2: 0 + 4 of 4 fits", env: with(push, "RUN_D", "4"), jobs: hostedFull, want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "completed jobs are not counted", env: push, jobs: slices.Concat(hostedFull, s1(4, "completed")), want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "this run's own jobs are not counted", env: push, jobs: slices.Concat(self, selJobs(4, selRunID, "queued", selSelfHosted, time.Hour), h(1, "in_progress")), want: hosted, notice: hfNote + ": hosted 1/12, bigdisk 0/4", notCall: fmt.Sprintf("/runs/%d/jobs", selRunID)},
		// One pool full: the other.
		{name: "the hosted pool full", env: push, jobs: hostedFull, want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "bigdisk full", env: push, jobs: slices.Concat(self, h(11, "in_progress"), s1(4, "in_progress")), want: hosted, notice: "the self-hosted pool is full"},
		// Both full: fewer queued wins, a tie self-hosted.
		{name: "both full, hosted more queued", env: push, jobs: slices.Concat(hostedFull, h(2, "queued"), s1(4, "in_progress"), s2(1, "queued")), want: selfPool},
		{name: "both full, self-hosted more queued", env: push, jobs: slices.Concat(hostedFull, h(1, "queued"), s1(5, "queued"), s2(2, "queued")), want: hosted},
		{name: "both full, a tie", env: push, jobs: slices.Concat(hostedFull, s1(4, "in_progress")), want: selfPool, notice: "both pools full: hosted 0 queued, self-hosted 0 queued"},
		// The limits.
		// v1.86.1: under balanced each limit is required; unset or 0 fails
		// the step before any call (v1.54: HS=12 with a warning, and C1 or C2
		// unset sent the run hosted).
		{name: "CI_HOSTED_SHARE unset: the step fails", env: vars("HS", ""), jobs: hostedFull, fail: "needs CI_HOSTED_SHARE, a whole number above 0", noCalls: true},
		{name: "CI_HOSTED_SHARE 3", env: vars("HS", "3"), jobs: slices.Concat(self, h(3, "in_progress")), want: selfPool, notice: "the hosted pool is full (3 of 3)"},
		{name: "CI_SELF_HOSTED_BIGDISK unset: the step fails", env: vars("C1", ""), jobs: hostedFull, fail: "needs CI_SELF_HOSTED_BIGDISK, a whole number above 0", noCalls: true},
		{name: "CI_SELF_HOSTED_BIGDISK_DOCKER 0: the step fails", env: vars("C2", "0"), jobs: hostedFull, fail: "needs CI_SELF_HOSTED_BIGDISK_DOCKER, a whole number above 0", noCalls: true},
		// Forks, other events and other forges: hosted with no call.
		{name: "a same-repository pull request, hosted full", env: gh("pull_request", prRef, selRepo), jobs: hostedFull, want: selfPool},
		{name: "a fork pull request, hosted full", env: gh("pull_request", prRef, "someone/repo"), jobs: hostedFull, want: hosted, notice: forkNote, noCalls: true},
		{name: "a deleted fork's pull request, hosted full", env: gh("pull_request", prRef, ""), jobs: hostedFull, want: hosted, notice: forkNote, noCalls: true},
		{name: "a fork pull_request_target, hosted full", env: gh("pull_request_target", main, "someone/repo"), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		{name: "a same-repository pull_request_target, hosted full", env: gh("pull_request_target", main, selRepo), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		{name: "a schedule run, hosted full", env: gh("schedule", main, ""), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		{name: "a workflow_dispatch run, hosted full", env: gh("workflow_dispatch", main, ""), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		{name: "a push to another branch, hosted full", env: gh("push", "refs/heads/topic", ""), jobs: hostedFull, want: hosted, notice: refused, noCalls: true},
		{name: "a push takes no fork check", env: gh("push", main, "someone/repo"), jobs: hostedFull, want: selfPool},
		{name: "off github.com, hosted full", env: selEnv{server: "https://gitea.example", event: "push", ref: main}, jobs: hostedFull, want: hosted, noCalls: true},
		// v1.79 two-way overflow: in a public repository a self-hosted job
		// queued past OW (90s) with no hosted job queued past it sends the run
		// hosted whatever the share says; v1.86.1: a hosted job queued past
		// OW at the hosted share, with no self-hosted one and the pools under
		// their caps, sends it self-hosted; a private repository keeps the
		// pool-full rules.
		{name: "a bigdisk job queued 700s, hosted free", env: push, jobs: slices.Concat(self, h(3, "in_progress"), selJobs(1, 8, "queued", selSelfHosted, 700*time.Second)), want: hosted, notice: "two-way overflow (v1.79), self-hosted backlogged"},
		{name: "a bigdisk-docker job queued 700s, hosted free", env: push, jobs: slices.Concat(self, h(3, "in_progress"), selJobs(1, 8, "queued", selDocker, 700*time.Second)), want: hosted, notice: "two-way overflow (v1.79), self-hosted backlogged"},
		{name: "a private repository does not overflow: both full, the shorter hosted queue", env: private, jobs: slices.Concat(hostedFull, selJobs(1, 8, "queued", selSelfHosted, 700*time.Second)), want: hosted, notice: "both pools full: hosted 0 queued, self-hosted 1 queued"},
		{name: "a bigdisk job queued 60s does not overflow", env: push, jobs: slices.Concat(self, h(3, "in_progress"), selJobs(1, 8, "queued", selSelfHosted, 60*time.Second)), want: hosted, notice: "the self-hosted pool is full"},
		{name: "a queued job of this run does not overflow", env: push, jobs: slices.Concat(self, h(1, "in_progress"), selJobs(2, selRunID, "queued", selDocker, time.Hour)), want: hosted, notice: hfNote + ": hosted 1/12, bigdisk 0/4, bigdisk-docker 0/4"},
		{name: "a self-hosted backlog overflows past a full hosted share", env: push, jobs: slices.Concat(hostedFull, selJobs(1, 8, "queued", selSelfHosted, 120*time.Second)), want: hosted, notice: "self-hosted backlogged"},
		{name: "a hosted job queued 120s at the share goes self-hosted (v1.86.1)", env: push, jobs: slices.Concat(hostedFull, selJobs(1, 7, "queued", selUbuntu, 120*time.Second)), want: selfPool, notice: "hosted backlogged (v1.86.1)"},
		{name: "a hosted job queued 120s below the share is no backlog: hosted first", env: push, jobs: slices.Concat(self, h(1, "in_progress"), selJobs(1, 7, "queued", selUbuntu, 120*time.Second)), want: hosted, notice: hfNote},
		{name: "a hosted backlog with bigdisk at C1: both full, the shorter self-hosted queue", env: push, jobs: slices.Concat(hostedFull, s1(4, "in_progress"), selJobs(1, 7, "queued", selUbuntu, 120*time.Second)), want: selfPool, notice: "both pools full: hosted 1 queued, self-hosted 0 queued"},
		// Both backlogged: both pools full, the shorter queue, a tie self-hosted.
		{name: "both backlogged: both full, a tie", env: push, jobs: slices.Concat(hostedFull, selJobs(1, 7, "queued", selUbuntu, 120*time.Second), selJobs(1, 8, "queued", selSelfHosted, 120*time.Second)), want: selfPool, notice: "both pools full: hosted 1 queued, self-hosted 1 queued"},
		// Private: no hosted-backlog overflow; the full hosted pool decides.
		{name: "a private repository: no hosted-backlog overflow", env: private, jobs: slices.Concat(hostedFull, selJobs(1, 7, "queued", selUbuntu, 120*time.Second)), want: selfPool, notice: "the hosted pool is full (13 of 12)"},
		// The listing.
		{name: "a second jobs page read in full", env: push, jobs: paged, want: selfPool, notice: "the hosted pool is full (12 of 12)"},
		{name: "a failed second jobs page", env: push, jobs: paged,
			break_: func(r map[string]selReply) { r[jobsURL(9, 2)] = selReply{code: 502, body: `{"message":"Bad Gateway"}`} },
			want:   hosted, warning: true},
		// v1.59: a list short of its total_count is a lower bound, named in a
		// ::notice, and the choice still uses it.
		{name: "a jobs list short of its total_count, hosted full", env: push, jobs: hostedFull,
			break_: func(r map[string]selReply) {
				r[jobsURL(7, 1)] = selReply{code: 200, body: strings.Replace(r[jobsURL(7, 1)].body, `"total_count":12`, `"total_count":13`, 1)}
				r[jobsURL(7, 2)] = selReply{code: 200, body: `{"total_count":13,"jobs":[]}`}
			},
			want: selfPool, notice: "12 of 13 entries"},
		{name: "a run list reply that is not 200", env: push, jobs: hostedFull,
			break_: func(r map[string]selReply) {
				r[runsURL("in_progress", 1)] = selReply{code: 403, body: `{"message":"Forbidden"}`}
			},
			want: hosted, warning: true},
		{name: "a run list with no total_count", env: push, jobs: hostedFull,
			break_: func(r map[string]selReply) {
				r[runsURL("queued", 1)] = selReply{code: 200, body: `{"workflow_runs":[]}`}
			},
			want: hosted, warning: true},
		{name: "curl fails", env: push, jobs: hostedFull,
			break_: func(r map[string]selReply) { r[jobsURL(7, 1)] = selReply{exit: 28} },
			want:   hosted, warning: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			replies := selFixture(c.jobs)
			if c.break_ != nil {
				c.break_(replies)
			}
			res := runSel(t, script, replies, c.env)
			if c.fail != "" {
				if res.rc != 1 || res.outputEntries != 0 {
					t.Fatalf("the step exited %d with %d output entries; want exit 1 and none\n%s", res.rc, res.outputEntries, res.stdout)
				}
				if !slices.ContainsFunc(strings.Split(res.stdout, "\n"), func(l string) bool {
					return strings.HasPrefix(l, "::error::") && strings.Contains(l, c.fail)
				}) {
					t.Errorf("want an ::error:: containing %q\n%s", c.fail, res.stdout)
				}
				if strings.Contains(res.stdout, "::warning::") {
					t.Errorf("a ::warning printed\n%s", res.stdout)
				}
				if c.noCalls && len(res.calls) != 0 {
					t.Errorf("the step called the API: %v", res.calls)
				}
				return
			}
			if res.rc != 0 {
				t.Fatalf("the step exited %d:\n%s", res.rc, res.stdout)
			}
			wantRunner, wantDocker := selHosted, selHosted
			switch {
			case c.labels != [2]string{}:
				wantRunner, wantDocker = c.labels[0], c.labels[1]
			case c.want == selfPool:
				wantRunner, wantDocker = selOverflow, selOverDock
			}
			if res.runner != wantRunner || res.runnerDocker != wantDocker || res.outputEntries != 2 {
				t.Fatalf("outputs runner=%s runner_docker=%s (%d entries); want runner=%s runner_docker=%s\n%s",
					res.runner, res.runnerDocker, res.outputEntries, wantRunner, wantDocker, res.stdout)
			}
			if has := strings.Contains(res.stdout, "::warning::"); has != c.warning {
				t.Errorf("a ::warning printed: %v, want %v\n%s", has, c.warning, res.stdout)
			}
			if c.notice != "" && !slices.ContainsFunc(strings.Split(res.stdout, "\n"), func(l string) bool {
				return strings.HasPrefix(l, "::notice::") && strings.Contains(l, c.notice)
			}) {
				t.Errorf("want a ::notice containing %q\n%s", c.notice, res.stdout)
			}
			if c.noCalls && len(res.calls) != 0 {
				t.Errorf("the step called the API: %v", res.calls)
			}
			if !c.noCalls && len(res.calls) == 0 {
				t.Errorf("the step made no API call\n%s", res.stdout)
			}
			for _, u := range res.calls {
				if !strings.HasPrefix(u, selAPI+"/") {
					t.Errorf("the step called %q, outside %s", u, selAPI)
				}
				if c.notCall != "" && strings.Contains(u, c.notCall) {
					t.Errorf("the step called %q", u)
				}
			}
		})
	}
}
