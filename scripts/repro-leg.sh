#!/usr/bin/env bash
# repro-leg.sh: one leg of the double build (reproducible-builds, #3451). Two
# legs build the release assets of one commit on two machines, each in the
# toolchain image; scripts/repro-compare.sh then compares them byte by byte.
#
#   repro-leg.sh npm-bundle <file>
#       on the runner: writes a tar with the Node.js and npm on PATH and an npm
#       cache holding every package sdk/javascript/package-lock.json names. The
#       toolchain image has neither, and a leg has no network.
#
#   repro-leg.sh run <a|b> <bundle> <command...>
#       in the toolchain image, from the checkout: copies the checkout to the
#       leg's own path and runs <command...> <dir> there, <dir> being the empty
#       directory it builds into. The legs differ in checkout path, home, user
#       name, umask and time zone; the caller gives leg b another uid
#       (IN_IMAGE_UID). On stdout comes one tar:
#         assets/   what the command built
#         names     what the command printed
#         strings   the checkout path, home, user and host name of the leg, as
#                   the options repro-compare.sh takes, one word a line
#
# Everything a leg writes is under one new directory of /var/tmp
# (REPRO_LEG_ROOT overrides it), its build cache included, so a leg takes
# nothing an earlier build left.
set -euo pipefail

die() { echo "repro-leg: $*" >&2; exit 1; }

npm_bundle() {
  local file=$1 prefix work
  prefix=$(cd "$(dirname "$(realpath "$(command -v node)")")/.." && pwd)
  [ -x "$prefix/bin/node" ] && [ -f "$prefix/lib/node_modules/npm/bin/npm-cli.js" ] \
    || die "no Node.js with its npm at $prefix"
  work=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: work is local
  trap "rm -rf '${work:?}'" EXIT
  git archive --format=tar HEAD sdk/javascript | tar -xf - -C "$work"
  (cd "$work/sdk/javascript" && npm ci --ignore-scripts --no-audit --no-fund --cache "$work/cache") >&2
  tar -cf "$file" -C "$prefix" bin/node lib/node_modules/npm -C "$work" cache
}

run() {
  local leg=$1 bundle=$2 base checkout user mask zone
  shift 2
  case $leg in
    a) user=repro-leg-a-user mask=022 zone=UTC checkout=checkout ;;
    b) user=repro-leg-b-user mask=077 zone=Asia/Kathmandu checkout=another/path/of/the/tree ;;
    *) die "'$leg' is not a or b" ;;
  esac
  base=${REPRO_LEG_ROOT:-/var/tmp}/repro-leg-$leg
  checkout=$base/$checkout
  [ -f "$bundle" ] || die "no npm bundle $bundle"
  mkdir "$base" || die "$base exists: a leg starts from nothing"
  umask "$mask"
  mkdir -p "$checkout" "$base/home/$user" "$base/npm/bin" "$base/out"
  # Extracted under the leg's umask, as a checkout made under it would be.
  tar -cf - . | tar --no-same-permissions -xf - -C "$checkout"
  tar -xf "$bundle" -C "$base/npm"
  printf '#!/bin/sh\nexec node %s "$@"\n' "$base/npm/lib/node_modules/npm/bin/npm-cli.js" > "$base/npm/bin/npm"
  chmod 0755 "$base/npm/bin/npm"

  export HOME=$base/home/$user USER=$user LOGNAME=$user TZ=$zone
  # An image without tzdata reads a zone's name as UTC: the POSIX form needs
  # no file.
  if [ "$leg" = b ]; then
    [ "$(date +%z)" = +0545 ] || TZ=NPT-5:45
    [ "$(date +%z)" = +0545 ] || die "leg b's time zone is not in effect"
  fi
  export PATH=$base/npm/bin:$PATH GOCACHE=$base/gocache
  export npm_config_cache=$base/npm/cache npm_config_offline=true npm_config_update_notifier=false

  cd "$checkout"
  "$@" "$base/out/assets" > "$base/out/names"
  printf '%s\n' --checkout "$checkout" --home "$HOME" --user "$user" --host "$HOSTNAME" > "$base/out/strings"
  tar -cf - -C "$base/out" assets names strings
}

case ${1:-} in
  npm-bundle) [ $# -eq 2 ] || die "usage: npm-bundle <file>"; npm_bundle "$2" ;;
  run) [ $# -ge 4 ] || die "usage: run <a|b> <bundle> <command...>"; shift; run "$@" ;;
  *) die "usage: npm-bundle <file> | run <a|b> <bundle> <command...>" ;;
esac
