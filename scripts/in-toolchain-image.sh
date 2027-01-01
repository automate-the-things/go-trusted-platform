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
# size.
#
# IN_IMAGE_CPUS_MAX (default 8) is the most CPUs a stage takes: it caps the
# container's --cpus, so one job cannot take every core of a runner host. The
# number itself is the job's own CPU quota, rounded up, or nproc when the job
# has none; IN_IMAGE_CPUS overrides it, and the cap holds for that too.
# IN_IMAGE_GOMAXPROCS (default: that number) lowers Go's parallelism in the
# container further and never raises it above --cpus: GOMAXPROCS is the
# default of `go build -p` and `go test -p`, so it bounds how many packages
# compile, link and test at once. None of these changes a package set or a
# test.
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
# IN_IMAGE_UID (default 10001, the image's user) is the uid and gid the
# container runs as and the checkout belongs to: one leg of the double build
# (scripts/repro-leg.sh) takes another. It is never root's, nor a system user's.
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
# v7 (#3134): no job step fetches a module. A cold volume is filled from the
# module cache image go-trusted-platform-modcache:<key> (`make -s
# modcache-image`, the Dockerfile's modcache stage, the same <key>): the
# daemon's copy, else the one scripts/ci-image-cache.sh pulls (MODCACHE_REF,
# the digest preflight resolved once, over the runner's registry mirror on a
# pool). Its files are copied into the volume, one populate per volume at a
# time (a daemon-wide lock container), and `go mod verify` of the root module,
# sdk/go and each build/tools-src module checks, with GOPROXY=off and no
# network, that the cached files match the hashes the cache recorded when they
# were downloaded; each build checks the modules it loads against go.sum
# (GOFLAGS=-mod=readonly). A pool runner that cannot
# get the image fails naming the key; a GitHub-hosted runner or a developer
# host builds it (`make docker-build-modcache`). `--modcache-key` prints <key>.
# v8 (#4517): with run tags (CI_IMAGE_RUN_TAG=1) on a pool runner the module
# cache image is used under the job's own name (scripts/ci-image-once.sh
# `tag`), never under the shared one, which another run's job can set. The
# volume stays shared: its files are checked before .complete is written.
#
set -euo pipefail

# modcache_key: the first 16 hex of a sha256 over the contents of go.sum,
# sdk/go/go.sum and every build/tools-src/*/go.sum, in sorted path order. A
# file that is missing is left out.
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

if [ "${1:-}" = --modcache-key ]; then
  modcache_key
  exit 0
fi

modcache_only=
if [ "${1:-}" = --modcache-volume ]; then
  modcache_only=1
  shift
fi
if [ "$#" -lt 1 ] || { [ -z "$modcache_only" ] && [ "$#" -lt 2 ]; }; then
  echo "usage: $0 <image> <command...>" >&2
  echo "       $0 --modcache-volume <image>" >&2
  echo "       $0 --modcache-key" >&2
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
# require_cpu_count exits 2 unless $2, the value of $1, is a decimal integer
# from 1 to 999999: a leading zero would read as octal in the arithmetic below.
require_cpu_count() {
  if ! [[ $2 =~ ^[1-9][0-9]{0,5}$ ]]; then
    echo "$1 must be a positive integer: $2" >&2
    exit 2
  fi
}
cpus=${IN_IMAGE_CPUS:-}
if [ -z "$cpus" ]; then
  quota=max period=100000
  if [ -r /sys/fs/cgroup/cpu.max ]; then read -r quota period < /sys/fs/cgroup/cpu.max; fi
  case $quota in
    max | "" | *[!0-9]*) cpus=$(nproc) ;;
    *) cpus=$(((quota + period - 1) / period)) ;;
  esac
fi
require_cpu_count IN_IMAGE_CPUS "$cpus"
cpus_max=${IN_IMAGE_CPUS_MAX:-8}
require_cpu_count IN_IMAGE_CPUS_MAX "$cpus_max"
if [ "$cpus" -gt "$cpus_max" ]; then cpus=$cpus_max; fi
gomaxprocs=${IN_IMAGE_GOMAXPROCS:-$cpus}
require_cpu_count IN_IMAGE_GOMAXPROCS "$gomaxprocs"
if [ "$gomaxprocs" -gt "$cpus" ]; then gomaxprocs=$cpus; fi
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

uid=${IN_IMAGE_UID:-10001}
if ! [[ $uid =~ ^[1-9][0-9]{3,8}$ ]]; then
  echo "IN_IMAGE_UID must be a uid of 1000 or more: $uid" >&2
  exit 2
fi
name="go-trusted-platform-ci-tc-$$-${RANDOM}"
args=(
  --name "$name"
  --init
  --cap-drop ALL
  --security-opt no-new-privileges:true
  --pids-limit 16384
  --cpus "$cpus"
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
modlock=
cleanup() {
  docker rm -f -v "$name" "$modname" "${name}-modsrc" >/dev/null 2>&1 || true
  if [ -n "$modlock" ]; then docker rm -f "$modlock" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# modcache_volume: the module cache volume's name for this checkout (v6):
# go-trusted-platform-ci-mod-<modcache_key>.
modcache_volume() {
  printf 'go-trusted-platform-ci-mod-%s\n' "$(modcache_key)"
}

# modcache_image <key>: the module cache image's name in this job: the shared
# go-trusted-platform-modcache:<key>, or with run tags on a pool runner this
# job's own name for it (v8, #4517).
modcache_image() {
  if [ "${CI_IMAGE_RUN_TAG:-}" = 1 ]; then
    scripts/ci-image-once.sh tag "go-trusted-platform-modcache:$1"
  else
    printf 'go-trusted-platform-modcache:%s\n' "$1"
  fi
}

# modcache_image_get <key>: make sure the daemon holds the module cache image
# modcache_image names (v7, #3134; v8). The daemon's copy, else the
# one scripts/ci-image-cache.sh pulls (MODCACHE_REF when preflight resolved
# it). A pool runner never builds it: a miss fails naming the key. A
# GitHub-hosted runner or a developer host builds it with the Dockerfile's
# modules stage.
modcache_image_get() {
  local key=$1 src envf
  src=$(modcache_image "$key") || exit 1
  docker image inspect "$src" >/dev/null 2>&1 && return 0
  if [ -n "${GITHUB_SERVER_URL:-}" ]; then
    IMAGE_REF=${MODCACHE_REF:-} IMAGE_TAR='' IMAGE_ID='' scripts/ci-image-cache.sh pull modcache >&2 || true
    docker image inspect "$src" >/dev/null 2>&1 && return 0
  fi
  if [ -n "${RUNNER_ENVIRONMENT:-}" ] && [ "$RUNNER_ENVIRONMENT" != github-hosted ]; then
    echo "in-toolchain-image: no module cache image for key $key ($src, ref '${MODCACHE_REF:-}'); a pool runner never fetches modules from the internet (#3134)" >&2
    exit 1
  fi
  echo "in-toolchain-image: building the module cache image $src" >&2
  envf=$(mktemp)
  for v in GOPRIVATE GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0; do
    if [ -n "${!v:-}" ]; then printf '%s=%s\n' "$v" "${!v}" >> "$envf"; fi
  done
  if ! make --no-print-directory docker-build-modcache MODULE_ENV_FILE="$envf" MODCACHE_IMAGE="$src" >&2; then
    rm -f "$envf"
    echo "in-toolchain-image: module cache image for key $key: build failed" >&2
    exit 1
  fi
  rm -f "$envf"
  docker image inspect "$src" >/dev/null 2>&1 || {
    echo "in-toolchain-image: make docker-build-modcache did not tag $src" >&2
    exit 1
  }
}

# modcache_complete <volume>: the volume exists and holds /gomodcache/.complete.
modcache_complete() {
  docker volume inspect "$1" >/dev/null 2>&1 &&
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
      -v "$1:/gomodcache:ro" --entrypoint test "$image" -f /gomodcache/.complete
}

# modcache_lock <volume>: hold the daemon-wide populate lock of the volume
# (v7, #3134), a never-started container named <volume>-populate-lock: the
# daemon creates a name once, so two populates of one volume on one daemon
# (the lint and test jobs of a run on one pool host) never copy into it at the
# same time; `docker cp` takes no lock and rewrites the files it unpacks. The
# lock is removed on exit; one older than MODCACHE_LOCK_STALE seconds (default
# 2400, longer than any populate) is a crashed holder's and is removed.
# Waits up to MODCACHE_LOCK_WAIT seconds (default 2700), then fails.
modcache_lock() {
  local lock="$1-populate-lock" waited=0 created now
  local stale=${MODCACHE_LOCK_STALE:-2400} maxwait=${MODCACHE_LOCK_WAIT:-2700}
  while ! docker create --name "$lock" --label go-trusted-platform.modcache-lock=1 \
    --network none "$image" /none >/dev/null 2>&1; do
    if created=$(docker inspect -f '{{.Created}}' "$lock" 2>/dev/null) &&
      created=$(date -d "$created" +%s 2>/dev/null) && now=$(date +%s) &&
      [ $((now - created)) -gt "$stale" ]; then
      echo "in-toolchain-image: removing the stale populate lock $lock" >&2
      docker rm -f "$lock" >/dev/null 2>&1 || true
      continue
    fi
    if [ "$waited" -ge "$maxwait" ]; then
      echo "in-toolchain-image: module cache volume $1: another populate held $lock for ${waited}s" >&2
      exit 1
    fi
    [ "$waited" -gt 0 ] || echo "in-toolchain-image: waiting for another populate of $1 ($lock)" >&2
    sleep 5
    waited=$((waited + 5))
  done
  modlock=$lock
}

# modcache_unlock: release the lock modcache_lock took.
modcache_unlock() {
  if [ -n "$modlock" ]; then docker rm -f "$modlock" >/dev/null 2>&1 || true; fi
  modlock=
}

# modcache_populate <volume>: make sure the volume holds the module cache.
# A volume with /gomodcache/.complete is used as it is. Otherwise (v7) the
# module cache image's /gomodcache is copied into it, and one container of the
# same image, as root, with no network and GOPROXY=off (only the go.mod/go.sum
# files and build/tools-src copied in), runs go mod verify for every module (the
# cache's own hashes; builds check go.sum), opens it
# for reading by any uid and writes .complete last. A populate that fails
# leaves no .complete and exits here, naming the key.
modcache_populate() {
  local vol=$1 key src srcname margs fill
  modcache_complete "$vol" && return 0
  # One populate at a time per volume; the one that waited finds it complete.
  modcache_lock "$vol"
  if modcache_complete "$vol"; then
    modcache_unlock
    return 0
  fi
  key=${vol#go-trusted-platform-ci-mod-}
  src=$(modcache_image "$key") || exit 1
  modcache_image_get "$key"
  echo "in-toolchain-image: populating module cache volume $vol from $src (no module proxy)" >&2
  srcname="${name}-modsrc"
  margs=(
    --name "$modname"
    --init
    --cap-drop ALL
    --security-opt no-new-privileges:true
    --pids-limit 16384
    --cpus "$cpus"
    --memory "$memory"
    --memory-swap "$memory"
    --ulimit nofile=65536:65536
    --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
    --network none
    --user 0:0
    --workdir /src
    --env HOME=/tmp
    --env GOMAXPROCS="$gomaxprocs"
    --env GOMODCACHE=/gomodcache
    --env GOFLAGS=-mod=readonly
    --env GOPROXY=off
    -v "$vol:/gomodcache"
  )
  if [ -n "$cgroup_parent" ]; then margs+=(--cgroup-parent "$cgroup_parent"); fi
  # shellcheck disable=SC2016 # expands in the container, not here
  fill='set -eu; go mod verify; (cd sdk/go && go mod verify); for d in build/tools-src/*/; do (cd "$d" && go mod verify); done; chmod -R a+rX /gomodcache; touch /gomodcache/.complete'
  if ! { docker volume create "$vol" >/dev/null &&
    docker create --name "$srcname" "$src" /none >/dev/null &&
    docker create "${margs[@]}" "$image" sh -c "$fill" >/dev/null &&
    docker cp "$srcname:/gomodcache" - | docker cp - "$modname:/" &&
    tar -C "$PWD" --owner=0 --group=0 --numeric-owner -cf - \
      go.mod go.sum sdk/go/go.mod sdk/go/go.sum build/tools-src |
    docker cp -a - "$modname:/src" &&
      docker start -a "$modname" >&2; }; then
    docker rm -f "$srcname" >/dev/null 2>&1 || true
    echo "in-toolchain-image: module cache volume $vol (key $key): populate from $src failed" >&2
    exit 1
  fi
  docker rm -f -v "$srcname" "$modname" >/dev/null 2>&1 || true
  modcache_unlock
}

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
