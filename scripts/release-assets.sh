#!/usr/bin/env bash
# release-assets.sh: the assets of a go-trusted-platform release v<version>
# (handbook software/conventions/gui-projects.md §4), built by the Makefile's
# own targets. .github/workflows/release.yml runs it on a tag on main.
#
#   release-assets.sh names <version>          the asset file names, one a line
#   release-assets.sh build <version> <dir>    builds every asset into <dir>
#                                              (absent or empty) and checks it
#   release-assets.sh check <version> <dir>    checks <dir> holds the release:
#                                              the named assets, the checksums,
#                                              every Go binary built with
#                                              -trimpath and -buildvcs=false,
#                                              the bare ones and those in the
#                                              server archive's bin/
#   release-assets.sh fips-module <standard|fips> <file>
#                                              checks the Go Cryptographic
#                                              Module in <file>, the text `go
#                                              version -m` prints for a binary:
#                                              a standard binary records none, a
#                                              fips one records the Makefile's
#                                              FIPS_MODULE
#   release-assets.sh integrity <file>         the npm integrity of a tarball
#   release-assets.sh push-images <version>    tags main's toolchain and
#                                              integration images <version> on
#                                              ghcr.io and pushes them
#   release-assets.sh it-keys <file>           checks the integration image
#                                              keys main's CI recorded for
#                                              this commit and prints them
#
# <version> is the tag without its v: 0.2.0-alpha. The assets:
#   <binary>-<version>-linux-<arch>        platformd, platformctl, gatewayd for
#                                          amd64 (make build) and arm64 (make
#                                          build-arm64 build-gatewayd-arm64)
#   go-trusted-platform-server-<version>-linux-amd64.tar.gz
#                                          the server and what it needs to start
#                                          with no external service (the
#                                          console's e2e tests): bin/platformd
#                                          (CGO, with the in-process TPM
#                                          simulator: make build-no-web
#                                          WITH_TPM_SIMULATOR=1),
#                                          bin/platformctl, config.yaml (the
#                                          web-test configuration on the
#                                          in-process TPM simulator) and
#                                          start.sh
#   go-trusted-platform-sdk-<version>.tgz  npm pack of sdk/javascript, built,
#                                          its version <version>
# and one <asset>.sha256 in sha256sum format for each. The server tarball is
# reproducible: sorted, owner 0, mtime the commit's, modes under umask 022,
# gzip without a name or time. The SDK is packed from the committed tree (git archive), so the
# checkout is never modified.
#
# push-images needs GITHUB_REPOSITORY and GHCR_TOKEN (the job's
# GITHUB_TOKEN, packages: write), and the daemon holding `make -s
# toolchain-image` and `make -s it-image` (scripts/ci-image-cache.sh pull).
# A tag ghcr.io already holds is never overwritten: published assets are
# immutable (release-versioning.md §3). When it holds this very image, a run
# that failed after that push is being repeated: the image is named, not
# pushed again. With another image, or when the registry does not answer
# whether it holds the tag, push-images fails. Its output is one line per
# image, <name>@<digest>.
#
# it-keys (#3146) reads the file ci-it-keys.env that ci.yml's
# integration-image job records on a push to main (artifact ci-it-keys):
# APK_INDEX_SUM, APT_REFRESH and IT_IMAGE, the package keys that job hashed
# and the `make -s it-image` tag they gave. `make -s it-image` hashes those
# keys with the tree, and APT_REFRESH is read from Debian's live indexes, so a
# release that re-reads them names another tag and misses main's image. it-keys
# accepts only those three keys, as plain tokens, checks that this checkout
# names IT_IMAGE with them, and prints the two keys as KEY=value lines for
# $GITHUB_ENV; anything else fails, so a release never guesses a tag.
set -euo pipefail

die() { echo "release-assets: $*" >&2; exit 1; }

BINARIES=(platformd platformctl gatewayd)
ARCHES=(amd64 arm64)
CORE=go-trusted-platform

check_version() {
  [[ ${1:-} =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "'${1:-}' is not <major>.<minor>.<patch>[-<pre>] (the tag without its v)"
}

server_name() { printf '%s-server-%s' "$CORE" "$1"; }
sdk_asset() { printf '%s-sdk-%s.tgz' "$CORE" "$1"; }

names() {
  local v=$1 b a f
  for b in "${BINARIES[@]}"; do
    for a in "${ARCHES[@]}"; do
      f="$b-$v-linux-$a"
      printf '%s\n%s.sha256\n' "$f" "$f"
    done
  done
  f="$(server_name "$v")-linux-amd64.tar.gz"
  printf '%s\n%s.sha256\n' "$f" "$f"
  f=$(sdk_asset "$v")
  printf '%s\n%s.sha256\n' "$f" "$f"
}

# The npm integrity (SRI sha512) of a file: what package-lock.json records
# for a tarball dependency and `npm ci` checks.
integrity() {
  [ -s "${1:-}" ] || die "no file '${1:-}' to hash"
  printf 'sha512-%s\n' "$(openssl dgst -sha512 -binary "$1" | base64 -w0)"
}

# The web-test configuration with the in-process TPM simulator in place of
# the devcontainer's swtpm socket, so the server starts with nothing beside it.
# A field of the one package `npm pack --json` wrote to $2.
pack_field() {
  node -p 'const j = require(process.argv[2]); (Array.isArray(j) ? j[0] : Object.values(j)[0])[process.argv[1]]' "$1" "$2"
}

server_config() {
  local src=configs/platform/standalone/web-test.example.yaml cfg out
  cfg=$(<"$src")
  out=${cfg//$'\n  simulator: false\n'/$'\n  simulator: true\n'}
  [ "$out" != "$cfg" ] || die "$src no longer sets 'simulator: false' under tpm:"
  printf '# %s, as released: the TPM is the in-process simulator.\n%s\n' "$src" "$out"
}

server_start_script() {
  cat <<'EOF'
#!/bin/sh
# Starts this release's platformd on a fresh platform, from this directory,
# as any user: trusted-data/ is wiped, the platform is initialised (--init)
# on the in-process TPM simulator, the daemon socket is
# trusted-data/platformd.sock and the webservice listens on :8443 with mTLS
# (config.yaml, as `make webservice`). Extra arguments go to `serve`.
set -eu
cd "$(dirname "$0")"
rm -rf trusted-data
mkdir -p trusted-data/etc
cp etc/softhsm.conf trusted-data/etc/softhsm.conf
exec bin/platformd --config config.yaml --init serve --socket-path trusted-data/platformd.sock --enable-mtls "$@"
EOF
}

build() {
  local v=$1 out=$2 root t work b a n f pack want got
  [ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || die "$out is not empty"
  mkdir -p "$out"
  out=$(cd "$out" && pwd)
  root=$(git rev-parse --show-toplevel)
  cd "$root"
  t=$(git log -1 --format=%ct)
  work=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: work is local
  trap "rm -rf '$work'" EXIT
  # The server archive and the SDK package record the modes of the files
  # made below: they are the release's, not the caller's umask's.
  umask 022

  # The binaries, by the Makefile's build targets, stamped with the version.
  make build build-arm64 build-gatewayd-arm64 "APP_VERSION=$v" >&2
  for b in "${BINARIES[@]}"; do
    install -m 0755 "bin/$b" "$out/$b-$v-linux-amd64"
    install -m 0755 "bin/aarch64/$b" "$out/$b-$v-linux-arm64"
  done

  # The standalone server.
  n=$(server_name "$v")
  mkdir -p "$work/server/$n/bin" "$work/server/$n/etc" "$work/sim"
  # platformd with the in-process TPM simulator (CGO, build-no-web), built
  # aside so the bare binaries above stay without it.
  make build-no-web WITH_TPM_SIMULATOR=1 "APP_VERSION=$v" \
    "PLATFORMD=$work/sim/platformd" "PLATFORMCTL=$work/sim/platformctl" \
    "GATEWAYD=$work/sim/gatewayd" "DEPLOYER_PIN=$work/sim/deployer-pin" >&2
  install -m 0755 "$work/sim/platformd" bin/platformctl "$work/server/$n/bin/"
  server_config > "$work/server/$n/config.yaml"
  server_start_script > "$work/server/$n/start.sh"
  chmod 0755 "$work/server/$n/start.sh"
  install -m 0644 configs/softhsm.conf "$work/server/$n/etc/softhsm.conf"
  tar -C "$work/server" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$t" \
    -cf - "$n" | gzip -9n > "$out/$n-linux-amd64.tar.gz"

  # The JavaScript SDK, from the committed tree, versioned and built.
  git archive --format=tar HEAD sdk/javascript | tar -xf - -C "$work"
  mkdir -p "$work/pack"
  (
    cd "$work/sdk/javascript"
    npm ci --ignore-scripts --no-audit --no-fund >&2
    npm version "$v" --no-git-tag-version --allow-same-version >/dev/null
    npm run build >&2
    npm pack --ignore-scripts --json --pack-destination "$work/pack" > "$work/pack.json"
  )
  # npm 10 prints an array of packed packages, npm 11 and later an object
  # keyed by package name.
  pack=$(pack_field filename "$work/pack.json")
  want=$(pack_field integrity "$work/pack.json")
  mv "$work/pack/$pack" "$out/$(sdk_asset "$v")"
  got=$(integrity "$out/$(sdk_asset "$v")")
  [ "$got" = "$want" ] || die "the SDK tarball's integrity $got is not npm pack's $want"

  # One sha256sum file per asset, then the set is checked against names.
  while IFS= read -r f; do
    case $f in *.sha256) ;; *) (cd "$out" && sha256sum "$f" > "$f.sha256") ;; esac
  done < <(names "$v")
  check "$v" "$out"
}

# The Go Cryptographic Module a FIPS build pins: FIPS_MODULE as the Makefile
# of this checkout sets it, whatever the caller's environment or make command
# line holds, and an exact version.
fips_pin() {
  local pin
  pin=$(env -u FIPS_MODULE -u MAKEFLAGS -u MAKEOVERRIDES make -s --no-print-directory \
    -C "$(dirname "${BASH_SOURCE[0]}")/.." print-fips-module) || die "make print-fips-module failed"
  [[ $pin =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "the Makefile's FIPS_MODULE '$pin' is not an exact version"
  printf '%s\n' "$pin"
}

# Which Go Cryptographic Module a binary holds, from the text `go version -m`
# printed for it. Go records the module of a GOFIPS140 build as
# "build GOFIPS140=<version>-<hash of its source snapshot>" and nothing for a
# build without one. A standard binary has neither a module nor the fips tag;
# a fips binary has the tag and the pinned version, with or without the hash.
check_fips_module() {
  local kind=$1 label=$2 info=$3 line module='' tagged=no pin
  while IFS= read -r line; do
    case $line in
      $'\tbuild\tGOFIPS140='*) module=${line#*GOFIPS140=} ;;
      $'\tbuild\t-tags='*) [[ ",${line#*-tags=}," != *,fips,* ]] || tagged=yes ;;
    esac
  done <<< "$info"
  case $kind in
    standard)
      [ -z "$module" ] || die "$label is a standard binary and records the Go Cryptographic Module $module"
      [ "$tagged" = no ] || die "$label is a standard binary and was built with the fips tag"
      ;;
    fips)
      pin=$(fips_pin) || exit 1
      [ "$tagged" = yes ] || die "$label is a FIPS binary and was built without the fips tag"
      [ -n "$module" ] || die "$label is a FIPS binary and records no Go Cryptographic Module, not $pin"
      [[ $module == "$pin" || $module =~ ^"$pin"-[0-9a-f]+$ ]] \
        || die "$label is a FIPS binary and records the Go Cryptographic Module $module, not $pin"
      ;;
    *) die "'$kind' is not standard or fips" ;;
  esac
}

# A Go binary is built as the release must be (reproducible-builds): with
# -trimpath, so no build path is in it, and with -buildvcs=false, so no VCS
# stamp (the checkout's state and time) is in it. Go records the first as
# "build -trimpath=true" and the second as the absence of every "build vcs"
# setting. Every binary of a release is a standard one: it holds no pinned Go
# Cryptographic Module (check_fips_module).
#
# An optional second argument names the file in the messages in place of its
# path (a member of the server archive, unpacked in a temporary directory);
# go version's own error output is then dropped, as it names that path.
check_go_binary() {
  local f=$1 label=${2:-$1} info
  if [ $# -gt 1 ]; then
    info=$(go version -m "$f" 2>/dev/null) || die "$label is not a Go binary (go version -m cannot read it)"
  else
    info=$(go version -m "$f") || die "go version -m cannot read $f"
  fi
  [[ $info == *$'\n\tpath\t'* ]] || die "$label is not a Go binary (go version -m reads no build information)"
  [[ $info == *$'\tbuild\t-trimpath=true\n'* ]] || die "$label was built without -trimpath"
  [[ $info != *$'\tbuild\tvcs'* ]] || die "$label carries a VCS stamp: it was built without -buildvcs=false"
  check_fips_module standard "$label" "$info"
}

# The EXIT trap of check_server_archive: removes the directory $1 the archive
# $2 was unpacked in. tar restores the archive's directory modes, and only
# root can remove files from a directory it cannot write, so the owner gets
# access first (chmod -R follows no symbolic link inside $1). A directory
# that stays fails the check, and is named so it can be removed by hand.
remove_unpacked() {
  local rc=$?
  chmod -R u+rwX "$1" 2>/dev/null || true   # rm below reports what matters
  if ! rm -rf "$1" 2>/dev/null; then
    echo "release-assets: cannot remove $1, where $2 was unpacked" >&2
    rc=1
  fi
  exit "$rc"
}

# The server archive holds bin/platformd and bin/platformctl as regular
# files in real directories, and every file in its bin/ is a Go binary built
# as check_go_binary requires. The names in bin/ are listed to a file first,
# so a listing that fails, or a list not read to its end, refuses the archive
# instead of leaving members unread. The archive is unpacked into a temporary
# directory of a subshell with its own EXIT trap, so build's trap stays; a die
# in the subshell ends the script. Messages name the archive and the member,
# never that directory, except when it cannot be removed.
check_server_archive() {
  local v=$1 out=$2 n asset tmp d m end
  n=$(server_name "$v")
  asset="$n-linux-amd64.tar.gz"
  (
    tmp=$(mktemp -d) || die "cannot make a directory to unpack $asset"
    # shellcheck disable=SC2064 # expand now: tmp is set
    trap "remove_unpacked '$tmp' '$asset'" EXIT
    mkdir "$tmp/tree" || die "cannot make a directory to unpack $asset"
    tar -xzf "$out/$asset" -C "$tmp/tree" --no-same-owner 2>/dev/null \
      || die "$asset is not a gzip tar that tar can read"
    for d in "$n" "$n/bin"; do
      [ -d "$tmp/tree/$d" ] && [ ! -L "$tmp/tree/$d" ] \
        || die "$asset: $d is missing or not a directory"
    done
    for m in platformd platformctl; do
      [ -f "$tmp/tree/$n/bin/$m" ] && [ ! -L "$tmp/tree/$n/bin/$m" ] \
        || die "$asset: bin/$m is missing or not a regular file"
    done
    # pipefail: a failure of find or of sort fails the listing.
    find "$tmp/tree/$n/bin" -mindepth 1 -maxdepth 1 -printf '%P\0' 2>/dev/null \
      | LC_ALL=C sort -z > "$tmp/members" || die "$asset: cannot list the files in bin/"
    # read reports an I/O error as it does the end of the file. No file name is
    # empty, so an empty record ends the list, and the loop must reach it.
    printf '\0' >> "$tmp/members" || die "$asset: cannot list the files in bin/"
    end=
    while IFS= read -r -d '' m; do
      if [ -z "$m" ]; then
        end=1
        break
      fi
      [[ $m != *[[:cntrl:]]* ]] || die "$asset: a file name in bin/ holds a control character"
      [ -f "$tmp/tree/$n/bin/$m" ] && [ ! -L "$tmp/tree/$n/bin/$m" ] \
        || die "$asset: bin/$m is not a regular file"
      check_go_binary "$tmp/tree/$n/bin/$m" "$asset: bin/$m"
    done < "$tmp/members"
    [ -n "$end" ] || die "$asset: cannot read the whole list of the files in bin/"
  ) || exit 1
}

# The directory holds exactly the named assets, none empty, every
# checksum matching, every Go binary built reproducibly.
check() {
  local v=$1 out=$2 b a f
  if ! diff <(names "$v" | LC_ALL=C sort) <(cd "$out" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | LC_ALL=C sort) >&2; then
    die "$out holds other files than the release names"
  fi
  while IFS= read -r f; do
    [ -s "$out/$f" ] || die "$f is empty"
    case $f in *.sha256) (cd "$out" && sha256sum --quiet -c "$f") || die "$f does not match" ;; esac
  done < <(names "$v")
  for b in "${BINARIES[@]}"; do
    for a in "${ARCHES[@]}"; do
      check_go_binary "$out/$b-$v-linux-$a"
    done
  done
  check_server_archive "$v" "$out"
  names "$v"
}

push_images() {
  local v=$1 repo fam local_tag path ref cfg err held want digest
  repo=${GITHUB_REPOSITORY:-}
  [ -n "$repo" ] || die "GITHUB_REPOSITORY is not set"
  [ -n "${GHCR_TOKEN:-}" ] || die "GHCR_TOKEN is not set (the job's GITHUB_TOKEN)"
  repo=$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')
  cfg=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: cfg is local
  trap "rm -rf '$cfg'" EXIT
  printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null
  for fam in toolchain it; do
    local_tag=$(make -s "$fam-image") || die "make -s $fam-image failed"
    path="$repo/$([ "$fam" = it ] && echo ci-it || echo toolchain)"
    ref="ghcr.io/$path:$v"
    docker image inspect "$local_tag" >/dev/null 2>&1 || die "the daemon holds no $local_tag (scripts/ci-image-cache.sh pull $fam)"
    if err=$(DOCKER_CONFIG=$cfg docker manifest inspect "$ref" 2>&1 >/dev/null); then
      DOCKER_CONFIG=$cfg docker pull -q "$ref" >/dev/null || die "ghcr.io holds $ref, but the pull that compares it failed"
      want=$(docker image inspect --format '{{.Id}}' "$local_tag") || die "cannot read the image ID of $local_tag"
      held=$(docker image inspect --format '{{.Id}}' "$ref") || die "cannot read the image ID of $ref"
      if [ "$held" != "$want" ]; then
        docker image rm "$ref" >/dev/null 2>&1 || true   # drops the pulled tag
        die "ghcr.io already holds $ref with another image than $local_tag; a published version is never overwritten"
      fi
      echo "release-assets: ghcr.io already holds $ref with this image; not pushed again" >&2
    else
      case $err in
        *"no such manifest"* | *"manifest unknown"* | *"name unknown"*) ;;
        *) die "cannot read whether ghcr.io holds $ref: $err" ;;
      esac
      docker tag "$local_tag" "$ref"
      DOCKER_CONFIG=$cfg docker push -q "$ref" >/dev/null || die "the push of $ref failed"
    fi
    # The image can carry the digest of another registry it was pulled from
    # too, so the digest is chosen by name.
    digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref") || die "cannot read the digest of $ref"
    digest=$(awk -v name="ghcr.io/$path@" 'index($0, name) == 1 && !n++' <<<"$digest")
    [ -n "$digest" ] || die "the daemon names no digest of $ref"
    printf '%s\n' "$digest"
    docker image rm "$ref" >/dev/null 2>&1 || true   # untags only
  done
}

it_keys() {
  local f=$1 line key val got
  local -A seen=()
  [ -n "$f" ] || die "usage: release-assets.sh it-keys <file>"
  [ -s "$f" ] || die "$f is missing or empty: main's CI recorded no integration image keys for this commit"
  while IFS= read -r line || [ -n "$line" ]; do
    [[ $line == *=* ]] || die "$f: a line is not KEY=value"
    key=${line%%=*}
    val=${line#*=}
    case $key in
      APK_INDEX_SUM | APT_REFRESH | IT_IMAGE) ;;
      *) die "$f: unknown key '$key'" ;;
    esac
    [ -z "${seen[$key]+x}" ] || die "$f: $key is set twice"
    [[ $val =~ ^[A-Za-z0-9_.:+-]*$ ]] || die "$f: the value of $key is not a plain token"
    seen[$key]=$val
  done < "$f"
  for key in APK_INDEX_SUM APT_REFRESH IT_IMAGE; do
    [ -n "${seen[$key]+x}" ] || die "$f does not set $key"
  done
  [ -n "${seen[APT_REFRESH]}" ] || die "$f: APT_REFRESH is empty"
  [[ ${seen[IT_IMAGE]} == *:?* ]] || die "$f: IT_IMAGE '${seen[IT_IMAGE]}' is not <name>:<tag>"
  got=$(APK_INDEX_SUM=${seen[APK_INDEX_SUM]} APT_REFRESH=${seen[APT_REFRESH]} make -s it-image) || die "make -s it-image failed"
  [ "$got" = "${seen[IT_IMAGE]}" ] \
    || die "with main's keys this checkout names $got, not ${seen[IT_IMAGE]}, the integration image main's CI named for this commit"
  printf 'APK_INDEX_SUM=%s\nAPT_REFRESH=%s\n' "${seen[APK_INDEX_SUM]}" "${seen[APT_REFRESH]}"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  names) check_version "${1:-}"; names "$1" ;;
  build)
    check_version "${1:-}"
    [ -n "${2:-}" ] || die "usage: release-assets.sh build <version> <dir>"
    build "$1" "$2"
    ;;
  check)
    check_version "${1:-}"
    [ -d "${2:-}" ] || die "usage: release-assets.sh check <version> <dir>"
    check "$1" "$2"
    ;;
  fips-module)
    [ -s "${2:-}" ] || die "usage: release-assets.sh fips-module <standard|fips> <file>"
    check_fips_module "$1" "$2" "$(<"$2")"
    ;;
  integrity) integrity "${1:-}" ;;
  push-images) check_version "${1:-}"; push_images "$1" ;;
  it-keys) it_keys "${1:-}" ;;
  *) die "usage: release-assets.sh names|build|check|push-images <version> [<dir>] | fips-module <standard|fips> <file> | integrity <file> | it-keys <file>" ;;
esac
