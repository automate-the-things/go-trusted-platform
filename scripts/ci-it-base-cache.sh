#!/usr/bin/env bash
# ci-it-base-cache.sh: the BuildKit registry cache of the integration image's
# tree-independent layers (#2896, CI speed round 2), on github.com only.
#
# Every layer before the integration stage's `COPY . /workspace` (the tools,
# modules, base-os and base stages, and the integration packages) depends only
# on the files `make -s it-base-tag` hashes, not on the tree. A push to main
# (.github/workflows/it-gocache.yml) exports those layers once per key to
#   ghcr.io/<owner>/<repo>/it-cache:base-<it-base-tag>
# and ci.yml's integration-image job imports them, so a new tree rebuilds only
# the COPY and warm stages. Pull request and merge_group runs only read.
# BuildKit checks each layer's own inputs, so a stale or foreign cache is a
# miss, and a miss (no entry, no token, a refused pull) builds the layers, as
# before: the import is a BuildKit warning, never an error.
#
#   ci-it-base-cache.sh ref            print the cache reference for this tree
#   ci-it-base-cache.sh config DIR     write a private Docker config to DIR that
#                                      authenticates ghcr.io with GHCR_TOKEN and
#                                      keeps this runner's buildx builders and
#                                      Docker contexts; the caller runs the build
#                                      with DOCKER_CONFIG=DIR and removes DIR
#   ci-it-base-cache.sh present        exit 0 when ghcr.io holds the reference
#                                      (needs DOCKER_CONFIG from `config`)
#
# The token reaches only the private config file (umask 077), never a command
# line or the runner's own Docker config. APT_REFRESH and APK_INDEX_SUM come
# from the caller's environment, as `make -s it-image` reads them.
set -euo pipefail

die() { echo "ci-it-base-cache: $*" >&2; exit 1; }

ref() {
  local repo key
  repo=${GITHUB_REPOSITORY:-}
  [ -n "$repo" ] || die "GITHUB_REPOSITORY is not set"
  key=$(make -s it-base-tag) || die "make -s it-base-tag failed"
  [[ $key =~ ^[0-9a-f]{16}$ ]] || die "make -s it-base-tag printed '$key', not a 16-hex key"
  printf 'ghcr.io/%s/it-cache:base-%s\n' "$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')" "$key"
}

case ${1:-} in
  ref)
    ref
    ;;
  config)
    dir=${2:-}
    [ -n "$dir" ] || die "usage: ci-it-base-cache.sh config DIR"
    [ -n "${GHCR_TOKEN:-}" ] || die "GHCR_TOKEN is not set (the job's GITHUB_TOKEN)"
    home=${DOCKER_CONFIG:-$HOME/.docker}
    mkdir -p "$dir"
    for sub in buildx contexts; do
      if [ -d "$home/$sub" ]; then ln -sfn "$home/$sub" "$dir/$sub"; fi
    done
    ctx=$(docker context show) || die "the Docker context could not be read"
    auth=$(printf 'x-access-token:%s' "$GHCR_TOKEN" | base64 | tr -d '\n')
    (umask 077 && printf '{"currentContext": "%s", "auths": {"ghcr.io": {"auth": "%s"}}}\n' "$ctx" "$auth" > "$dir/config.json")
    ;;
  present)
    r=$(ref)
    docker buildx imagetools inspect "$r" >/dev/null 2>&1
    ;;
  *)
    die "usage: ci-it-base-cache.sh ref | config DIR | present"
    ;;
esac
