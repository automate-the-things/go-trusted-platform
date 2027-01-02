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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// pushImagesDockerStub is a docker whose daemon and registry are directories:
// $DOCKER_STUB/daemon and $DOCKER_STUB/registry hold one file per image name,
// with the image ID as its text. Every call but login is written to
// $DOCKER_STUB/calls. INSPECT_ERROR makes `manifest inspect` fail with that
// text and PUSH_REFUSED makes the push of the names it is part of fail.
const pushImagesDockerStub = `#!/bin/bash
file() { printf '%s' "${1//\//_}"; }
daemon=$DOCKER_STUB/daemon
registry=$DOCKER_STUB/registry
[ "$1" = login ] && { cat >/dev/null; exit 0; }
echo "$*" >> "$DOCKER_STUB/calls"
last=${!#}
name=$(file "$last")
case "$1 $2" in
  "manifest inspect")
    [ -z "$INSPECT_ERROR" ] || { echo "$INSPECT_ERROR" >&2; exit 1; }
    [ -f "$registry/$name" ] || { echo "no such manifest: $last" >&2; exit 1; }
    echo '{}'
    ;;
  "pull -q")
    cp "$registry/$name" "$daemon/$name" || exit 1
    echo "$last"
    ;;
  "push -q")
    if [ -n "$PUSH_REFUSED" ] && [[ $last == *"$PUSH_REFUSED"* ]]; then echo "denied" >&2; exit 1; fi
    cp "$daemon/$name" "$registry/$name" || exit 1
    echo "$last"
    ;;
  "tag "*) cp "$daemon/$(file "$2")" "$daemon/$(file "$3")" ;;
  "image rm") rm "$daemon/$name" ;;
  "image inspect")
    [ -f "$daemon/$name" ] || { echo "No such image: $last" >&2; exit 1; }
    id=$(cat "$daemon/$name")
    case "$*" in
      *RepoDigests*)
        echo "mirror.example/cache@sha256:$id"
        [ ! -f "$registry/$name" ] || echo "${last%:*}@sha256:$id"
        echo
        ;;
      *.Id*) echo "sha256:$id" ;;
      *) echo '[]' ;;
    esac
    ;;
  *) echo "unexpected docker $*" >&2; exit 2 ;;
esac
`

const (
	pushedToolchain = "ghcr.io/owner/project/toolchain:1.2.3-alpha"
	pushedIT        = "ghcr.io/owner/project/ci-it:1.2.3-alpha"
	pushedImages    = "ghcr.io/owner/project/toolchain@sha256:aaaa\nghcr.io/owner/project/ci-it@sha256:bbbb\n"
)

// pushImagesHarness runs `release-assets.sh push-images 1.2.3-alpha` against
// the docker stub, with a make that names the local images.
type pushImagesHarness struct {
	t   *testing.T
	dir string
}

func newPushImagesHarness(t *testing.T) *pushImagesHarness {
	t.Helper()
	h := &pushImagesHarness{t: t, dir: t.TempDir()}
	for _, d := range []string{"bin", "daemon", "registry"} {
		require.NoError(t, os.Mkdir(filepath.Join(h.dir, d), 0o755))
	}
	require.NoError(t, writeExecutable(filepath.Join(h.dir, "bin", "docker"), []byte(pushImagesDockerStub), 0o755))
	require.NoError(t, writeExecutable(filepath.Join(h.dir, "bin", "make"), []byte("#!/bin/bash\necho \"local/$2:key\"\n"), 0o755))
	h.set("daemon", "local/toolchain-image:key", "aaaa")
	h.set("daemon", "local/it-image:key", "bbbb")
	return h
}

func (h *pushImagesHarness) file(store, image string) string {
	return filepath.Join(h.dir, store, strings.ReplaceAll(image, "/", "_"))
}

func (h *pushImagesHarness) set(store, image, id string) {
	h.t.Helper()
	require.NoError(h.t, os.WriteFile(h.file(store, image), []byte(id), 0o644))
}

// run returns the script's standard output and standard error.
func (h *pushImagesHarness) run(env ...string) (string, string, error) {
	cmd := exec.Command("bash", releaseAssetsScript, "push-images", "1.2.3-alpha")
	cmd.Dir = repoRoot(h.t)
	cmd.Env = append(makeEnv(),
		"PATH="+filepath.Join(h.dir, "bin")+":"+os.Getenv("PATH"),
		"DOCKER_STUB="+h.dir,
		"GITHUB_REPOSITORY=Owner/Project",
		"GHCR_TOKEN=stub",
		"INSPECT_ERROR=",
		"PUSH_REFUSED=",
	)
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// pushes returns the names pushed so far, refused ones included.
func (h *pushImagesHarness) pushes() []string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, "calls"))
	require.NoError(h.t, err)
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if name, ok := strings.CutPrefix(line, "push -q "); ok {
			out = append(out, name)
		}
	}
	return out
}

// TestReleasePushImagesResumesAHalfFinishedPush: the release job is run again
// when the second push fails. The first image is there by then, and the second
// run has to name it and push the other one.
func TestReleasePushImagesResumesAHalfFinishedPush(t *testing.T) {
	t.Parallel()
	h := newPushImagesHarness(t)
	_, stderr, err := h.run("PUSH_REFUSED=/ci-it:")
	require.Error(t, err)
	require.Contains(t, stderr, "the push of "+pushedIT+" failed")
	require.Equal(t, []string{pushedToolchain, pushedIT}, h.pushes())

	stdout, stderr, err := h.run()
	require.NoError(t, err, stderr)
	require.Equal(t, pushedImages, stdout)
	require.Equal(t, []string{pushedToolchain, pushedIT, pushedIT}, h.pushes(), "an image the registry holds is pushed again")
	require.Contains(t, stderr, "already holds "+pushedToolchain)

	stdout, stderr, err = h.run()
	require.NoError(t, err, stderr)
	require.Equal(t, pushedImages, stdout, "a run after a complete push names the same images")
	require.Len(t, h.pushes(), 3)
}

// TestReleasePushImagesNeverOverwritesAnotherImage: a published version stays
// what it is.
func TestReleasePushImagesNeverOverwritesAnotherImage(t *testing.T) {
	h := newPushImagesHarness(t)
	h.set("registry", pushedToolchain, "cccc")
	stdout, stderr, err := h.run()
	require.Error(t, err)
	require.Empty(t, stdout)
	require.Contains(t, stderr, "never overwritten")
	require.Empty(t, h.pushes())
	held, err := os.ReadFile(h.file("registry", pushedToolchain))
	require.NoError(t, err)
	require.Equal(t, "cccc", string(held))
	require.NoFileExists(t, h.file("daemon", pushedToolchain), "the pulled tag stays in the daemon")
}

// TestReleasePushImagesStopsWhenTheRegistryDoesNotAnswer: an error that does
// not say the tag is absent is no leave to push over it.
func TestReleasePushImagesStopsWhenTheRegistryDoesNotAnswer(t *testing.T) {
	h := newPushImagesHarness(t)
	h.set("registry", pushedToolchain, "cccc")
	_, stderr, err := h.run("INSPECT_ERROR=net/http: TLS handshake timeout")
	require.Error(t, err)
	require.Contains(t, stderr, "cannot read whether ghcr.io holds "+pushedToolchain)
	require.Empty(t, h.pushes())
}
