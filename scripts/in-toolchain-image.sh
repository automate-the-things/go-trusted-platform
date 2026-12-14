#!/usr/bin/env bash
# Run a command in the toolchain image against a COPY of the checkout.
#
#   usage: scripts/in-toolchain-image.sh <image> <command...>
#   e.g.   scripts/in-toolchain-image.sh go-trusted-platform-toolchain:abc make build
#
# How CI runs a stage in the devcontainer image (handbook ci-standard.md §2). A
# CI runner reaches its Docker daemon through a socket, so a bind mount would
# resolve on the daemon's host, where the checkout does not exist. This
# creates the container, streams the checkout into it (`.git` included: the
# Makefile reads the tag and hash for LDFLAGS) owned by the image's non-root
# user, then starts it and returns the command's exit status. It works the
# same against a local daemon; on a workstation `make docker-run CMD=...`
# (bind mount) is the shorter path.
#
# The container is hardened where a copy-in allows it: every capability
# dropped, no-new-privileges, bounded ulimits and pids, a non-root user, no
# network. The root filesystem is writable only because `docker cp` cannot
# write into a read-only one.
#
# The pids bound counts threads (cgroup v2). 4096 was too low on the 80-thread
# CI hosts: gosec's package loading forks `go` processes whose threads passed
# it, and the fork failed with "resource temporarily unavailable" (2026-10-24).
# 16384 keeps it bounded.
#
# IN_IMAGE_NETWORK=bridge gives the container a network, for the stages that
# must reach one: `make deps-check` asks the module proxy for the newest
# releases, and `make security` fetches the vulnerability databases. Only then
# are GOPROXY reopened, a writable module cache used under /gocache, and the
# forge credentials passed through, by NAME from this environment (the four
# variables dependency-resolution.md §6 has the runner inject), so no token
# ever appears on a command line.
#
# IN_IMAGE_MEMORY bounds the container's memory (default 8g), and
# --memory-swap is set to the same size, so the container gets no swap: a
# stage that outgrows it is OOM-killed and fails, instead of swapping the
# shared runner host. Unbounded, `make test test-sdk-go` reached 24.2 GB and
# `make security` 17.0 GB on a runner host, which then swapped (#1178). The
# /tmp tmpfs is charged to the same limit. Each ci.yml step sets its own
# size. IN_IMAGE_GOMAXPROCS (default 16) caps Go's parallelism in the
# container: GOMAXPROCS is the default of `go build -p` and `go test -p`, so
# it bounds how many packages compile, link and test at once, which on an
# 80-thread host is otherwise 80. It changes no package set and no test.
# IN_IMAGE_GOMEMLIMIT (default unset) sets GOMEMLIMIT in the container, so the
# Go GC works hard before the cgroup limit kills a large process; govulncheck's
# symbol scan reached 16.7 GB under 16g (#1425).
# CI_CGROUP_PARENT (default ci.slice) is the container's --cgroup-parent, so
# the runner host's ci.slice bounds every CI container together; without it a
# container runs in system.slice, outside that bound (#1178). Set it empty to
# pass no --cgroup-parent (a developer host with no ci.slice).
#
# IN_IMAGE_COPY=<host file>:<container path> copies one more file, outside the
# checkout, into the container before it starts, owned by the run's user: the
# trivy image step's `docker save` archive (#1272), which is kept out of the
# checkout so no other step streams it. The container path's directory must
# exist once the checkout is in (e.g. /src), and must not be under /tmp, whose
# tmpfs hides what is copied before start. Unset, nothing more is copied.
#
# The container is named go-trusted-platform-ci-tc-<pid>-<random>, under the
# prefix scripts/reap-stale-ci-stacks.sh reaps, and is removed on every exit.
# v4 (ci-template v1.29.4 and v1.29.5, Company Agent rulings 261(c) and
# 262(a)): Go's build and link scratch
# (TMPDIR, GOTMPDIR) is an anonymous volume on the image's /var/tmp
# (IN_IMAGE_SCRATCH overrides), on the daemon's data disk, not the 3 GB /tmp
# tmpfs, and removed with the container. A scratch directory that is missing or not writable fails
# the stage by name. A bridge stage's GOPROXY puts DEVCACHE_GOPROXY (Athens)
# first when the runner sets it: <DEVCACHE_GOPROXY>|https://proxy.golang.org,
# so any error falls through to the public proxy.
# v5 (ci-template v1.34.1): no `direct` entry in that chain
# (dependency-resolution.md, "No direct fetch, anywhere"); a private path is
# fetched by GOPRIVATE/GONOPROXY, never through GOPROXY.
# v6 (DS-11241): the toolchain image carries no module cache. `trivy image`
# scans it before it is published, with secret scanning on, and the test
# fixtures and sample keys of third-party modules in a baked cache read as
# secrets and refused the publish; the scan is unchanged. A network=none stage
# mounts the cache read-only at /gomodcache instead, from the volume
# go-trusted-platform-ci-mod-<key>, where <key> is the first 16 hex of a sha256
# over go.sum, sdk/go/go.sum and every build/tools-src/*/go.sum (sorted path
# order). A volume without /gomodcache/.complete is populated first, once per
# go.sum set, by one bridge container of the same image (root, the GOPROXY
# chain and forge credentials above, only the go.mod/go.sum files and
# build/tools-src copied in), which writes .complete last; a populate that
# fails stops the script by name. GOPROXY stays off and the network none in
# the stage itself. Bridge stages are unchanged: they keep the writable cache
# under /gocache. `--modcache-volume <image>` only populates and prints the
# volume's name, for `make docker-run` (compose.yaml).
#
set -euo pipefail

modcache_only=
case ${1:-} in
  --modcache-volume) modcache_only=volume; shift ;;
  --modcache-build) modcache_only=build; shift ;;
  --modcache-image) modcache_only=image; shift ;;
esac
if [ "$modcache_only" = image ]; then
  [ "$#" -eq 0 ] || { echo "usage: $0 --modcache-image" >&2; exit 2; }
  set -- -
fi
if [ "$#" -lt 1 ] || { [ -z "$modcache_only" ] && [ "$#" -lt 2 ]; }; then
  echo "usage: $0 <image> <command...>" >&2
  echo "       $0 --modcache-volume <image>" >&2
  echo "       $0 --modcache-build <image>" >&2
  echo "       $0 --modcache-image" >&2
  exit 2
fi
image=$1
shift
network=${IN_IMAGE_NETWORK:-none}
case $network in
  none | bridge) ;;
  *) echo "IN_IMAGE_NETWORK must be none or bridge: $network" >&2; exit 2 ;;
esac
memory=${IN_IMAGE_MEMORY:-8g}
if ! [[ $memory =~ ^[1-9][0-9]*[mg]$ ]]; then
  echo "IN_IMAGE_MEMORY must be a size in m or g, e.g. 16g: $memory" >&2
  exit 2
fi
scratch=${IN_IMAGE_SCRATCH:-/var/tmp}
case $scratch in
  /*) ;;
  *) echo "IN_IMAGE_SCRATCH must be an absolute path: $scratch" >&2; exit 2 ;;
esac
gomaxprocs=${IN_IMAGE_GOMAXPROCS:-16}
if ! [[ $gomaxprocs =~ ^[1-9][0-9]*$ ]]; then
  echo "IN_IMAGE_GOMAXPROCS must be a positive integer: $gomaxprocs" >&2
  exit 2
fi
gomemlimit=${IN_IMAGE_GOMEMLIMIT:-}
if [ -n "$gomemlimit" ] && ! [[ $gomemlimit =~ ^[1-9][0-9]*(B|KiB|MiB|GiB|TiB)$ ]]; then
  echo "IN_IMAGE_GOMEMLIMIT must be a Go memory limit such as 18GiB, or empty: $gomemlimit" >&2
  exit 2
fi
cgroup_parent=${CI_CGROUP_PARENT-ci.slice}
if [ -n "$cgroup_parent" ] && ! [[ $cgroup_parent =~ ^[A-Za-z0-9][A-Za-z0-9_.@:/-]*$ ]]; then
  echo "CI_CGROUP_PARENT must be a cgroup name such as ci.slice, or empty: $cgroup_parent" >&2
  exit 2
fi
copy=${IN_IMAGE_COPY:-}
copy_src=
copy_dest=
if [ -n "$copy" ]; then
  copy_src=${copy%%:*}
  copy_dest=${copy#*:}
  if [ "$copy_src" = "$copy" ] || [ ! -f "$copy_src" ] ||
    ! [[ $copy_dest =~ ^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$ ]] || [[ $copy_dest == /tmp/* ]]; then
    echo "IN_IMAGE_COPY must be <host file>:<absolute container path outside /tmp>: $copy" >&2
    exit 2
  fi
fi

uid=10001
name="go-trusted-platform-ci-tc-$$-${RANDOM}"
args=(
  --name "$name"
  --init
  --cap-drop ALL
  --security-opt no-new-privileges:true
  --pids-limit 16384
  --memory "$memory"
  --memory-swap "$memory"
  --ulimit memlock=67108864:67108864
  --ulimit core=1048576:1048576
  --ulimit nofile=65536:65536
  --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
  # Go's build and link scratch on disk, not the tmpfs (v4, above).
  -v "$scratch"
  --env TMPDIR="$scratch"
  --env GOTMPDIR="$scratch"
  --network "$network"
  --user "$uid:$uid"
  --workdir /src
  --env HOME=/tmp
  --env CI="${CI:-}"
  --env GOMAXPROCS="$gomaxprocs"
)
[ -n "$gomemlimit" ] && args+=(--env GOMEMLIMIT="$gomemlimit")
if [ -n "$cgroup_parent" ]; then
  args+=(--cgroup-parent "$cgroup_parent")
fi
if [ "$network" = bridge ]; then
  # The read-only module cache volume (v6) is not mounted here: it holds only
  # the build lists of the modules go.sum names; the stages that walk
  # further fetch more. The writable one starts empty, so a stage downloads
  # its whole graph (gigabytes): it goes beside the build cache on disk, not
  # in the 3g /tmp tmpfs, where it left no room for trivy's DB (#933).
  args+=(--env "GOPROXY=${DEVCACHE_GOPROXY:+$DEVCACHE_GOPROXY|}https://proxy.golang.org" --env GOMODCACHE=/gocache/mod)
  # ci-template v1.36: the Trivy database repositories the runner sets (the
  # dev-cache ghcr mirror on the LAN first, the public ones after) travel
  # with the stage, so `make security` and `trivy image` fetch the vulnerability
  # and Java databases from the LAN instead of the internet.
  for v in GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 \
    TRIVY_DB_REPOSITORY TRIVY_JAVA_DB_REPOSITORY TRIVY_INSECURE; do
    if [ -n "${!v:-}" ]; then args+=(--env "$v"); fi
  done
fi

modname="${name}-mod"
srcname="${name}-src"
buildvol="${name}-build"
cleanup() {
  docker rm -f -v "$name" "$modname" "$srcname" >/dev/null 2>&1 || true
  docker volume rm "$buildvol" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# modcache_key: the first 16 hex of a sha256 over the contents of go.sum,
# sdk/go/go.sum and every build/tools-src/*/go.sum, in sorted path order (v6).
# A file that is missing is left out.
modcache_key() {
  local f files=() sorted=() sum
  for f in go.sum sdk/go/go.sum build/tools-src/*/go.sum; do
    if [ -f "$f" ]; then files+=("$f"); fi
  done
  if [ "${#files[@]}" -gt 0 ]; then
    mapfile -t sorted < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort)
    sum=$(cat -- "${sorted[@]}" | sha256sum)
  else
    sum=$(printf '' | sha256sum)
  fi
  printf '%s\n' "${sum:0:16}"
}

# modcache_volume: the module cache volume's name for this checkout (v6).
modcache_volume() { printf 'go-trusted-platform-ci-mod-%s\n' "$(modcache_key)"; }

# modcache_image: the module cache image's tag for this checkout (v7), keyed
# as the volume.
modcache_image() { printf 'go-trusted-platform-modcache:%s\n' "$(modcache_key)"; }

# modcache_build <image tag>: build this checkout's module cache image (v7),
# FROM-scratch-like, with the cache at /gomodcache. One bridge container of
# the toolchain image, as root, downloads the modules of go.mod, sdk/go and
# each build/tools-src module into a scratch volume (only those files are
# copied in) with the GOPROXY chain below and the forge credentials; the
# volume's /gomodcache is then imported as the image. CI runs it once per
# go.sum set, in the hosted toolchain job (scripts/ci-image-cache.sh
# handover), which publishes the image; a workstation runs it on its first
# cold volume. A pool job never does: it reaches no module proxy.
modcache_build() {
  local img=$1 margs v fill c
  echo "in-toolchain-image: building module cache image $img from the module proxy" >&2
  margs=(
    --name "$modname"
    --init
    --cap-drop ALL
    --security-opt no-new-privileges:true
    --pids-limit 16384
    --memory "$memory"
    --memory-swap "$memory"
    --ulimit nofile=65536:65536
    --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
    --network bridge
    --user 0:0
    --workdir /src
    --env HOME=/tmp
    --env GOMAXPROCS="$gomaxprocs"
    --env GOMODCACHE=/gomodcache
    --env GOFLAGS=-mod=readonly
    --env "GOPROXY=${DEVCACHE_GOPROXY:+$DEVCACHE_GOPROXY|}${GOPROXY:-https://proxy.golang.org}"
    -v "$buildvol:/gomodcache"
  )
  if [ -n "$cgroup_parent" ]; then margs+=(--cgroup-parent "$cgroup_parent"); fi
  for v in GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0; do
    if [ -n "${!v:-}" ]; then margs+=(--env "$v"); fi
  done
  # shellcheck disable=SC2016 # expands in the container, not here
  fill='set -eu; go mod download; go mod verify; (cd sdk/go && go mod download && go mod verify); for d in build/tools-src/*/; do (cd "$d" && go mod download); done; chmod -R a+rX /gomodcache'
  if ! { docker volume create "$buildvol" >/dev/null &&
    docker create "${margs[@]}" "$image" sh -c "$fill" >/dev/null &&
    tar -C "$PWD" --owner=0 --group=0 --numeric-owner -cf - \
      go.mod go.sum sdk/go/go.mod sdk/go/go.sum build/tools-src |
    docker cp -a - "$modname:/src" &&
      docker start -a "$modname" >&2; }; then
    echo "in-toolchain-image: module cache image $img: download failed" >&2
    exit 1
  fi
  if ! { c=$(docker create -v "$buildvol:/gomodcache" "$image" true) &&
    docker cp "$c:/gomodcache" - | docker import - "$img" >/dev/null; }; then
    echo "in-toolchain-image: module cache image $img: import failed" >&2
    exit 1
  fi
  docker rm -f -v "$c" "$modname" >/dev/null 2>&1 || true
  docker volume rm "$buildvol" >/dev/null 2>&1 || true
}

# modcache_populate <volume>: make sure the volume holds the module cache.
# A volume with /gomodcache/.complete is used as it is. Otherwise it is filled
# from this host's module cache image, `modcache_image` (v7, #3134): in CI the
# run's handed-over copy, which a job pulls with scripts/ci-image-cache.sh
# pull-ref before its first stage; with no network, as root, the image's
# /gomodcache is unpacked into the volume, `go mod verify` checks it against
# go.sum and sdk/go/go.sum with the module proxy off, the cache is opened for
# reading by any uid and .complete is written last. In CI (CI set) a missing
# image fails here naming the key: no populate reaches a module proxy. Outside
# CI a missing image is built first (modcache_build). A populate that fails
# leaves no .complete and exits here.
modcache_populate() {
  local vol=$1 img vargs verify
  if docker volume inspect "$vol" >/dev/null 2>&1 &&
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
      -v "$vol:/gomodcache:ro" --entrypoint test "$image" -f /gomodcache/.complete; then
    return 0
  fi
  img=$(modcache_image)
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    if [ -n "${CI:-}" ]; then
      echo "in-toolchain-image: module cache key $(modcache_key): $img is not on this host; CI fills $vol only from the run's handed-over copy (scripts/ci-image-cache.sh pull-ref), never from a module proxy" >&2
      exit 1
    fi
    modcache_build "$img"
  fi
  echo "in-toolchain-image: populating module cache volume $vol from $img (this host's copy, no network)" >&2
  vargs=(
    --init
    --cap-drop ALL
    --security-opt no-new-privileges:true
    --pids-limit 16384
    --memory "$memory"
    --memory-swap "$memory"
    --ulimit nofile=65536:65536
    --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
    --network none
    --user 0:0
    --env HOME=/tmp
    --env GOMAXPROCS="$gomaxprocs"
    --env GOMODCACHE=/gomodcache
    --env GOFLAGS=-mod=readonly
    --env GOPROXY=off
    -v "$vol:/gomodcache"
  )
  if [ -n "$cgroup_parent" ]; then vargs+=(--cgroup-parent "$cgroup_parent"); fi
  # shellcheck disable=SC2016 # expands in the container, not here
  verify='set -eu; go mod verify; (cd sdk/go && go mod verify); chmod -R a+rX /gomodcache; touch /gomodcache/.complete'
  if ! { docker volume create "$vol" >/dev/null &&
    docker create --name "$srcname" "$img" /none >/dev/null &&
    docker cp "$srcname:/gomodcache" - |
    docker run -i --rm "${vargs[@]}" --entrypoint tar "$image" \
      -xf - -C / --no-same-owner --delay-directory-restore &&
    docker create --name "$modname" --workdir /src "${vargs[@]}" "$image" sh -c "$verify" >/dev/null &&
    tar -C "$PWD" --owner=0 --group=0 --numeric-owner -cf - \
      go.mod go.sum sdk/go/go.mod sdk/go/go.sum |
    docker cp -a - "$modname:/src" &&
      docker start -a "$modname" >&2; }; then
    echo "in-toolchain-image: module cache volume $vol: populate from $img failed" >&2
    exit 1
  fi
  docker rm -f -v "$srcname" "$modname" >/dev/null 2>&1 || true
}

if [ "$modcache_only" = image ]; then
  # The module cache image's tag on stdout, for scripts/ci-image-cache.sh.
  modcache_image
  exit 0
fi
if [ "$modcache_only" = build ]; then
  # The hosted toolchain job (scripts/ci-image-cache.sh handover): build the
  # module cache image unless the daemon holds it; its tag on stdout.
  modimg=$(modcache_image)
  if ! docker image inspect "$modimg" >/dev/null 2>&1; then modcache_build "$modimg"; fi
  printf '%s\n' "$modimg"
  exit 0
fi
if [ -n "$modcache_only" ]; then
  # The volume's name on stdout, for compose.yaml's toolchain service.
  modvol=$(modcache_volume)
  modcache_populate "$modvol"
  printf '%s\n' "$modvol"
  exit 0
fi
if [ "$network" = none ]; then
  # The image carries no module cache (v6): mount this checkout's, read-only.
  # GOPROXY stays off and the network none.
  modvol=$(modcache_volume)
  modcache_populate "$modvol"
  args+=(-v "$modvol:/gomodcache:ro")
fi

# The scratch directory is checked in the container first (v4), so a missing
# or unwritable one fails the stage here by name, not later as ENOSPC or EACCES.
# shellcheck disable=SC2016 # expands in the container, not here
guard='[ -d "$TMPDIR" ] && [ -w "$TMPDIR" ] || { echo "in-toolchain-image: scratch directory $TMPDIR is missing or not writable" >&2; exit 2; }'
docker create "${args[@]}" "$image" sh -c "$guard; $*" >/dev/null
tar -C "$PWD" --owner="$uid" --group="$uid" --numeric-owner -cf - . |
  docker cp -a - "$name:/src"
if [ -n "$copy_src" ]; then
  tar -C "$(dirname "$copy_src")" --owner="$uid" --group="$uid" --numeric-owner \
    --transform "s|.*|$(basename "$copy_dest")|" -cf - "$(basename "$copy_src")" |
    docker cp -a - "$name:$(dirname "$copy_dest")"
fi
docker start -a "$name"
