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

// #4517: every job names the images it builds or pulls for its own run, so an
// image another job left on the daemon under the name all runs share is never
// used by a job that must not trust it. These tests drive
// scripts/ci-image-once.sh and scripts/ci-image-cache.sh with a fake docker.

// fakeOnceDocker is a docker CLI over a directory: tags/<name> holds the image
// id a tag names, images/<id> an image the daemon holds, containers/<name> the
// image a created container uses, labels the --label of each container. It
// knows the commands the two scripts run and refuses every other one.
const fakeOnceDocker = `#!/usr/bin/env bash
s=$FAKE_DOCKER_STATE
enc() { printf '%s' "$1" | tr '/:@' '___'; }
resolve() {
  if [ -f "$s/tags/$(enc "$1")" ]; then cat "$s/tags/$(enc "$1")"
  elif [ -f "$s/images/$(enc "$1")" ]; then echo "$1"
  else echo "Error response from daemon: No such image: $1" >&2; return 1; fi
}
hold() { : > "$s/images/$(enc "$1")"; echo "$1" > "$s/tags/$(enc "$2")"; }
unknown() { echo "fake docker: $*" >&2; echo "$*" >> "$s/unknown"; exit 2; }
case "$1 ${2:-}" in
  'image inspect')
    [ "$3" = -f ] || { resolve "$3" >/dev/null || exit 1; echo '[]'; exit 0; }
    [ "$4" = '{{.Id}}' ] || unknown "$@"
    resolve "$5" ;;
  'image rm') rm "$s/tags/$(enc "$3")" 2>/dev/null ;;
  'inspect -f')
    [ -f "$s/containers/$4" ] || { echo "Error: No such container: $4" >&2; exit 1; }
    case "$3" in
      '{{.Id}}') echo "$4" ;;
      '{{.Image}}') cat "$s/containers/$4" ;;
      '{{.Created}}') date -u +%Y-%m-%dT%H:%M:%SZ ;;
      *) unknown "$@" ;;
    esac ;;
  'create --pull')
    [ "$3 $4" = 'never --name' ] || unknown "$@"
    name=$5; shift 5
    label=
    if [ "$1" = --label ]; then label=$2; shift 2; fi
    id=$(resolve "$1") || exit 1
    (set -C; echo "$id" > "$s/containers/$name") 2>/dev/null || { echo "Conflict: $name" >&2; exit 1; }
    [ -z "$label" ] || echo "$name $label" >> "$s/labels"
    echo "$name" ;;
  'ps -aq')
    [ "$3" = --filter ] || unknown "$@"
    for f in "$s/containers/${4#name=^}"*; do [ ! -f "$f" ] || basename "$f"; done ;;
  'import -') cat >/dev/null; hold sha256:empty "$3" ;;
  tag\ *) id=$(resolve "$2") || exit 1; echo "$id" > "$s/tags/$(enc "$3")" ;;
  rm\ *) rm "$s/containers/$2" 2>/dev/null ;;
  login\ *) cat >/dev/null ;;
  'pull -q') echo "$3" >> "$s/pulled"; hold "$FAKE_PULLED_ID" "$3" ;;
  'load -q') hold "$FAKE_LOADED_ID" "$FAKE_LOADED_TAG" ;;
  *) unknown "$@" ;;
esac
`

// fakeOnceMake prints the shared image names and builds FAKE_BUILT_ID under
// the name its command line gives.
const fakeOnceMake = `#!/usr/bin/env bash
if [ "$1" = -s ]; then
  case $2 in
    toolchain-image | it-image | tools-image | modcache-image) echo "gtp-${2%-image}:0011223344556677"; exit 0 ;;
    *-hash) echo 0011223344556677; exit 0 ;;
  esac
fi
echo "fake make: $*" >&2
exit 2
`

const (
	onceShared   = "gtp-it:0011223344556677"
	onceRunTag   = "-r4517-2"
	oncePullPath = "ghcr.io/acme/platform/ci-it"
)

var (
	onceForeign   = "sha256:" + strings.Repeat("f", 64) // what another run left
	onceOwn       = "sha256:" + strings.Repeat("a", 64) // what this job builds
	oncePublished = "sha256:" + strings.Repeat("c", 64) // what main published
	onceDigest    = "sha256:" + strings.Repeat("d", 64) // its digest
	onceJobName   = regexp.MustCompile(`^gtp-it:0011223344556677-j[0-9a-f]{16}-r4517-2$`)
)

// onceHost is one runner host: a fake daemon that every job on it shares.
type onceHost struct {
	dir, bin, state string
}

func newOnceHost(t *testing.T) onceHost {
	t.Helper()
	dir := t.TempDir()
	h := onceHost{dir: dir, bin: filepath.Join(dir, "bin"), state: filepath.Join(dir, "state")}
	for _, d := range []string{h.bin, filepath.Join(h.state, "tags"), filepath.Join(h.state, "images"), filepath.Join(h.state, "containers")} {
		require.NoError(t, os.MkdirAll(d, 0o755))
	}
	require.NoError(t, writeExecutable(filepath.Join(h.bin, "docker"), []byte(fakeOnceDocker), 0o755))
	require.NoError(t, writeExecutable(filepath.Join(h.bin, "make"), []byte(fakeOnceMake), 0o755))
	return h
}

func onceEnc(name string) string {
	return strings.NewReplacer("/", "_", ":", "_", "@", "_").Replace(name)
}

// holds puts an image on the daemon under each of the tags.
func (h onceHost) holds(t *testing.T, id string, tags ...string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(h.state, "images", onceEnc(id)), nil, 0o644))
	for _, tag := range tags {
		require.NoError(t, os.WriteFile(filepath.Join(h.state, "tags", onceEnc(tag)), []byte(id+"\n"), 0o644))
	}
}

// names is the image id the tag names, empty for no such tag.
func (h onceHost) names(tag string) string { return h.read(filepath.Join("tags", onceEnc(tag))) }

func (h onceHost) read(name string) string {
	data, _ := os.ReadFile(filepath.Join(h.state, name))
	return strings.TrimSpace(string(data))
}

// onceJob is one job on the host, with a RUNNER_TEMP of its own.
type onceJob struct {
	onceHost
	tmp string
	env []string
}

func (h onceHost) job(t *testing.T, event string, env ...string) onceJob {
	t.Helper()
	tmp := t.TempDir()
	return onceJob{onceHost: h, tmp: tmp, env: append([]string{
		"PATH=" + h.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + h.dir, "TMPDIR=" + tmp, "RUNNER_TEMP=" + tmp,
		"FAKE_DOCKER_STATE=" + h.state, "FAKE_PULLED_ID=" + oncePublished,
		"CI_IMAGE_RUN_TAG=1", "RUNNER_ENVIRONMENT=self-hosted",
		"GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY=acme/platform",
		"GITHUB_EVENT_NAME=" + event, "GITHUB_RUN_ID=4517", "GITHUB_RUN_ATTEMPT=2",
		"IMAGE_ONCE_RETRY=0", "IMAGE_ONCE_POLL=0.1", "CI_PULL_RETRY_WAIT=0", "CI_PULL_WAIT=0", "CI_PULL_TRIES=1",
	}, env...)}
}

// run runs a script of the repository in the job and returns its stdout and
// everything it printed on stderr.
func (j onceJob) run(t *testing.T, script string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return j.runEnv(t, nil, script, args...)
}

func (j onceJob) runEnv(t *testing.T, env []string, script string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", append([]string{filepath.Join(root, "scripts", script)}, args...)...)
	cmd.Dir = root
	cmd.Env = append(append([]string{}, j.env...), env...)
	var out, errs strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errs
	err = cmd.Run()
	require.Empty(t, j.read("unknown"), "the fake docker does not know a command the script runs")
	return strings.TrimSpace(out.String()), strings.TrimSpace(errs.String()), err
}

func (j onceJob) name(t *testing.T) string {
	t.Helper()
	out, errs, err := j.run(t, "ci-image-once.sh", "tag", onceShared)
	require.NoError(t, err, errs)
	return out
}

// build builds onceOwn (or id) under the job's name through ci-image-once.sh;
// ran is the file that says whether the command ran.
func (j onceJob) build(t *testing.T, id string) (ran bool, log string) {
	t.Helper()
	mark := filepath.Join(t.TempDir(), "ran")
	name := j.name(t)
	cmd := `: > "$1"; : > "$FAKE_DOCKER_STATE/images/$(printf '%s' "$2" | tr : _)"; docker tag "$2" "$3"`
	out, errs, err := j.run(t, "ci-image-once.sh", "build", "--own", onceShared, "--", "bash", "-c", cmd, "build", mark, id, name)
	require.NoError(t, err, out+errs)
	_, statErr := os.Stat(mark)
	return statErr == nil, out + errs
}

// TestCIImageOnceNamesEachJobsImage: a pull request run has one name for all
// its jobs; a main, scheduled or merge queue job has a name no other job has,
// the same in all its steps; a hosted runner and a job without
// CI_IMAGE_RUN_TAG keep the shared name.
func TestCIImageOnceNamesEachJobsImage(t *testing.T) {
	t.Parallel()
	h := newOnceHost(t)
	for _, event := range []string{"pull_request", "workflow_dispatch"} {
		require.Equal(t, onceShared+onceRunTag, h.job(t, event).name(t), event)
	}
	for _, event := range []string{"push", "schedule", "merge_group"} {
		a, b := h.job(t, event), h.job(t, event)
		first := a.name(t)
		require.Regexp(t, onceJobName, first, event)
		require.Equal(t, first, a.name(t), "%s: a second step names another image", event)
		require.NotEqual(t, first, b.name(t), "%s: two jobs of one run share a name", event)
		// A name that already carries the job's suffix gets no second one.
		again, errs, err := a.run(t, "ci-image-once.sh", "tag", first)
		require.NoError(t, err, errs)
		require.Equal(t, first, again)
	}
	require.Equal(t, onceShared, h.job(t, "push", "RUNNER_ENVIRONMENT=github-hosted").name(t))
	require.Equal(t, onceShared, h.job(t, "push", "CI_IMAGE_RUN_TAG=").name(t))

	// The name lives in RUNNER_TEMP: with none the job has no name and stops.
	out, errs, err := h.job(t, "push", "RUNNER_TEMP=").run(t, "ci-image-once.sh", "tag", onceShared)
	require.Error(t, err, out)
	require.Contains(t, errs, "RUNNER_TEMP is not set")
	require.Empty(t, out, "a job with no name of its own printed one")
}

// TestCIImageOnceRefusesAnImageAnotherJobLeft: a main or merge queue job
// builds its own image where another job left one under the shared name, or
// under this run's; a pull request job may use the one that is there.
func TestCIImageOnceRefusesAnImageAnotherJobLeft(t *testing.T) {
	t.Parallel()
	for _, event := range []string{"push", "schedule", "merge_group"} {
		h := newOnceHost(t)
		h.holds(t, onceForeign, onceShared, onceShared+onceRunTag)
		j := h.job(t, event)
		for _, cmd := range []string{"built", "take"} {
			out, _, err := j.run(t, "ci-image-once.sh", cmd, onceShared)
			require.Error(t, err, "%s: %s took the other job's image: %s", event, cmd, out)
		}
		require.Empty(t, j.names(j.name(t)), "%s: a refused image has this job's name", event)
		ran, log := j.build(t, onceOwn)
		require.True(t, ran, "%s: the job built nothing: %s", event, log)
		require.Equal(t, onceOwn, j.names(j.name(t)), event)
		require.Contains(t, j.read("labels"), "ci.run-image="+j.name(t), "no container keeps the job's name in use")
		// Built once in this job, and again in the next job of the same run.
		ran, log = j.build(t, onceForeign)
		require.False(t, ran, "%s: a second build in one job: %s", event, log)
		next := h.job(t, event)
		ran, log = next.build(t, oncePublished)
		require.True(t, ran, "%s: the run's next job took this job's image: %s", event, log)
		require.Equal(t, oncePublished, next.names(next.name(t)), event)
		require.Equal(t, onceOwn, j.names(j.name(t)), "%s: the next job moved this job's name", event)
	}

	h := newOnceHost(t)
	h.holds(t, onceForeign, onceShared)
	j := h.job(t, "pull_request")
	ran, log := j.build(t, onceOwn)
	require.False(t, ran, "a pull request job built an image the host holds: %s", log)
	require.Equal(t, onceForeign, h.names(onceShared+onceRunTag))
	// The run keeps it when another run moves the shared name.
	h.holds(t, onceOwn, onceShared)
	_, errs, err := j.run(t, "ci-image-once.sh", "built", onceShared)
	require.NoError(t, err, errs)
	require.Equal(t, onceForeign, h.names(onceShared+onceRunTag))
}

// TestCIImageOnceFailsABuildOfAnotherName: a build command that does not take
// the job's name from its command line leaves none, and the step fails.
func TestCIImageOnceFailsABuildOfAnotherName(t *testing.T) {
	t.Parallel()
	h := newOnceHost(t)
	h.holds(t, onceOwn)
	j := h.job(t, "push")
	out, errs, err := j.run(t, "ci-image-once.sh", "build", "--own", onceShared, "--", "docker", "tag", onceOwn, onceShared)
	require.Error(t, err, out)
	require.Contains(t, errs, "the build ended without an error, but the daemon holds no "+j.name(t))
}

// TestCIImageCachePullRefusesAnImageAnotherJobLeft: a main or merge queue job
// that cannot ask the registry leaves the image under the shared name alone
// and does not use it; with a digest it uses the image of that digest.
func TestCIImageCachePullRefusesAnImageAnotherJobLeft(t *testing.T) {
	t.Parallel()
	ref := oncePullPath + "@" + onceDigest
	for _, event := range []string{"push", "merge_group"} {
		h := newOnceHost(t)
		h.holds(t, onceForeign, onceShared)
		j := h.job(t, event)
		out, errs, err := j.run(t, "ci-image-cache.sh", "pull", "it")
		require.Error(t, err, "%s: pull took the other job's image: %s", event, out)
		require.Contains(t, out, "this run does not use the daemon's "+onceShared+" ("+onceForeign+"), and leaves it", errs)
		require.Equal(t, onceForeign, h.names(onceShared), "%s: another run's containers start by the shared name", event)
		require.Empty(t, h.names(j.name(t)), event)
		// It is not handed on, published or scanned as this job's either.
		for _, args := range [][]string{{"save", "it", filepath.Join(j.tmp, "it.tar")}, {"scan", "it"}} {
			_, errs, err = j.run(t, "ci-image-cache.sh", args...)
			require.Error(t, err, "%s: %v", event, args)
			require.Contains(t, errs, "this job has no "+onceShared+" to "+args[0])
		}

		out, errs, err = j.runEnv(t, []string{"IMAGE_REF=" + ref, "GHCR_TOKEN=t"}, "ci-image-cache.sh", "pull", "it")
		require.NoError(t, err, out+errs)
		require.Equal(t, ref, h.read("pulled"), event)
		require.Equal(t, oncePublished, h.names(j.name(t)), event)
	}
}

// TestCIImageCachePullWritesTheVerifiedID: with PULL_ID_FILE, pull writes the
// id of the image it checked against a digest, on every way it takes one, and
// takes none on trust: then it fails and writes no id.
func TestCIImageCachePullWritesTheVerifiedID(t *testing.T) {
	t.Parallel()
	ref := oncePullPath + "@" + onceDigest
	pull := func(t *testing.T, j onceJob, env ...string) (id, log string, err error) {
		t.Helper()
		f := filepath.Join(t.TempDir(), "id")
		out, errs, err := j.runEnv(t, append([]string{"PULL_ID_FILE=" + f}, env...), "ci-image-cache.sh", "pull", "it")
		data, _ := os.ReadFile(f)
		return strings.TrimSpace(string(data)), out + errs, err
	}

	for _, event := range []string{"pull_request", "push", "merge_group"} {
		t.Run(event, func(t *testing.T) {
			h := newOnceHost(t)
			h.holds(t, onceForeign, onceShared)
			j := h.job(t, event)
			id, log, err := pull(t, j)
			require.Error(t, err, "took the shared image unchecked: %s", log)
			require.Empty(t, id, log)

			id, log, err = pull(t, j, "IMAGE_REF="+ref, "GHCR_TOKEN=t")
			require.NoError(t, err, log)
			require.Equal(t, oncePublished, id, log)
			require.Equal(t, oncePublished, h.names(j.name(t)))
		})
	}

	t.Run("a pull request run pulls a digest once", func(t *testing.T) {
		h := newOnceHost(t)
		for range 2 {
			id, log, err := pull(t, h.job(t, "pull_request"), "IMAGE_REF="+ref, "GHCR_TOKEN=t")
			require.NoError(t, err, log)
			require.Equal(t, oncePublished, id, log)
		}
		require.Equal(t, ref, h.read("pulled"), "the run's second job pulled again")
	})

	t.Run("the host holds the digest's image", func(t *testing.T) {
		// A daemon whose image ids are digests: main's image needs no pull.
		h := newOnceHost(t)
		h.holds(t, onceDigest)
		h.holds(t, onceForeign, onceShared)
		j := h.job(t, "push")
		id, log, err := pull(t, j, "IMAGE_REF="+ref, "GHCR_TOKEN=t")
		require.NoError(t, err, log)
		require.Equal(t, onceDigest, id, log)
		require.Equal(t, onceDigest, h.names(j.name(t)))
		require.Empty(t, h.read("pulled"))
	})

	t.Run("the run uses another image", func(t *testing.T) {
		// Another job of the pull request took the shared image first: the
		// run's name stays on it, and it is not reported as the digest's.
		h := newOnceHost(t)
		h.holds(t, onceForeign, onceShared)
		_, errs, err := h.job(t, "pull_request").run(t, "ci-image-once.sh", "take", onceShared)
		require.NoError(t, err, errs)
		// With no digest to check it against, its id is not given out.
		id, log, err := pull(t, h.job(t, "pull_request"))
		require.Error(t, err, log)
		require.Empty(t, id, log)
		id, log, err = pull(t, h.job(t, "pull_request"), "IMAGE_REF="+ref, "GHCR_TOKEN=t")
		require.Error(t, err, log)
		require.Contains(t, log, "is not the image of "+onceDigest)
		require.Empty(t, id, log)
		require.Equal(t, onceForeign, h.names(onceShared+onceRunTag))
	})

	t.Run("an image handed over", func(t *testing.T) {
		h := newOnceHost(t)
		tar := filepath.Join(h.dir, "it.tar")
		require.NoError(t, os.WriteFile(tar, []byte("image"), 0o644))
		j := h.job(t, "push", "RUNNER_ENVIRONMENT=github-hosted", "IMAGE_TAR="+tar, "FAKE_LOADED_ID="+onceOwn, "FAKE_LOADED_TAG="+onceShared)
		id, log, err := pull(t, j, "IMAGE_ID="+onceOwn)
		require.NoError(t, err, log)
		require.Equal(t, onceOwn, id, log)
		id, log, err = pull(t, j, "IMAGE_ID="+oncePublished)
		require.Error(t, err, log)
		require.Contains(t, log, "not the builder's "+oncePublished)
		require.Empty(t, id, log)
	})
}

// TestCIImageNamesReachTheBuilds: the names of the toolchain, tools and module
// cache images are the caller's to give, and in-toolchain-image.sh gives the
// module cache image this job's name.
func TestCIImageNamesReachTheBuilds(t *testing.T) {
	t.Parallel()
	recipe := func(target string, vars ...string) string {
		cmd := exec.Command("make", append([]string{"-n", "--no-print-directory", target, "APT_REFRESH=test", "MODULE_ENV_FILE=/dev/null"}, vars...)...)
		cmd.Dir = repoRoot(t)
		cmd.Env = makeEnv()
		out, err := cmd.Output()
		require.NoError(t, err, target)
		return string(out)
	}
	tc := recipe("docker-build-toolchain", "TOOLCHAIN_IMAGE=own:tc", "TOOLS_IMAGE=own:tools")
	require.Contains(t, tc, "docker image inspect -f '{{.Id}}' own:tools")
	require.Contains(t, tc, "docker create own:tools ")
	require.Contains(t, tc, "--target toolchain -t own:tc ")
	require.Contains(t, recipe("docker-build-modcache", "MODCACHE_IMAGE=own:mod"), "--target modcache -t own:mod ")

	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "in-toolchain-image.sh"))
	require.NoError(t, err)
	fn, ok := offlineShellFunc(string(script), "modcache_image")
	require.True(t, ok, "in-toolchain-image.sh has no modcache_image()")
	h := newOnceHost(t)
	modcache := func(j onceJob) string {
		cmd := exec.Command("bash", "-euc", fn+"\nmodcache_image 0011")
		cmd.Dir, cmd.Env = repoRoot(t), j.env
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	const shared = "go-trusted-platform-modcache:0011"
	require.Equal(t, shared+onceRunTag, modcache(h.job(t, "pull_request")))
	require.Regexp(t, "^"+shared+"-j[0-9a-f]{16}"+onceRunTag+"$", modcache(h.job(t, "push")))
	require.Equal(t, shared, modcache(h.job(t, "push", "CI_IMAGE_RUN_TAG=")))
}
