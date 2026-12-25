#!/usr/bin/env bash
# scripts/devcontainer-goproxy-test.sh: the module proxy and the apt proxy
# reach the devcontainer builds only as the BuildKit secrets goproxy and
# aptproxy (handbook devcontainer.md §4, ci-template v1.85.3, #2953). With a
# stub docker on PATH it runs the toolchain and integration builds and proves,
# for GO_BUILD_PROXY and APT_PROXY each:
#   (1) the secret's env source holds the variable;
#   (2) no docker argument carries the value or a build arg of the variable;
#   (3) make prints no value;
#   (4) the Dockerfile declares no ARG or ENV that carries the proxy.
# No Docker daemon and no network are needed.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# The recipes under test read these from the caller: a pool runner exports
# RUNNER_ENVIRONMENT=self-hosted, which makes docker-build-toolchain refuse to
# build the tools image (wanted there), and CI exports TOOLS_IMAGE_ID and the
# buildx variables. The stub docker has no tools image, so the run clears
# them and builds the tools image as a developer's machine does.
unset RUNNER_ENVIRONMENT TOOLS_IMAGE_ID BUILDX_BUILDER BUILDX_CLIENT_LOAD \
	APT_PROXY APK_INDEX_SUM MODULE_ENV_FILE MAKEFLAGS MFLAGS
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat >"$work/docker" <<'EOF'
#!/bin/sh
case "$1 $2" in
"image inspect") exit 1 ;;
esac
case " $* " in
*" build "*)
	printf '%s\n' "$@" >"$STUB_DIR/args"
	printf '%s' "${GO_BUILD_PROXY:-}" >"$STUB_DIR/env"
	printf '%s' "${APT_PROXY:-}" >"$STUB_DIR/aptenv"
	;;
esac
exit 0
EOF
chmod +x "$work/docker"

value='http://module-cache.invalid:3000|https://proxy.golang.org'
aptvalue='http://apt-cache.invalid:3142'
fail=0
for target in docker-build-toolchain docker-build-integration; do
	rm -f "$work/args" "$work/env" "$work/aptenv"
	if ! out=$(cd "$root" && PATH="$work:$PATH" STUB_DIR="$work" \
		make --no-print-directory "$target" GO_BUILD_PROXY="$value" APT_PROXY="$aptvalue" APT_REFRESH=test 2>&1); then
		echo "FAIL $target: make failed: $out" >&2
		fail=1
		continue
	fi
	grep -qx 'id=goproxy,env=GO_BUILD_PROXY' "$work/args" 2>/dev/null ||
		{ echo "FAIL $target: (1) no goproxy secret on the build" >&2; fail=1; }
	[ "$(cat "$work/env" 2>/dev/null)" = "$value" ] ||
		{ echo "FAIL $target: (1) the secret's source does not hold GO_BUILD_PROXY" >&2; fail=1; }
	grep -qx 'id=aptproxy,env=APT_PROXY' "$work/args" 2>/dev/null ||
		{ echo "FAIL $target: (1) no aptproxy secret on the build" >&2; fail=1; }
	[ "$(cat "$work/aptenv" 2>/dev/null)" = "$aptvalue" ] ||
		{ echo "FAIL $target: (1) the secret's source does not hold APT_PROXY" >&2; fail=1; }
	if grep -qe 'module-cache.invalid' -e 'GO_BUILD_PROXY=' "$work/args" 2>/dev/null; then
		echo "FAIL $target: (2) the module proxy is on the docker command line" >&2
		fail=1
	fi
	if grep -qe 'apt-cache.invalid' -e 'APT_PROXY=' "$work/args" 2>/dev/null; then
		echo "FAIL $target: (2) the apt proxy is on the docker command line" >&2
		fail=1
	fi
	case $out in *module-cache.invalid*) echo "FAIL $target: (3) make printed the module proxy" >&2; fail=1 ;; esac
	case $out in *apt-cache.invalid*) echo "FAIL $target: (3) make printed the apt proxy" >&2; fail=1 ;; esac
done
if grep -nE '^[[:space:]]*(ARG|ENV)[[:space:]].*(GO_BUILD_PROXY|DEVCACHE_|GOPROXY=\$)' "$root/build/docker/devcontainer/Dockerfile" >/dev/null; then
	echo "FAIL: (4) the Dockerfile declares an ARG or ENV that carries the module proxy" >&2
	fail=1
fi
if grep -nE '^[[:space:]]*(ARG|ENV)[[:space:]].*APT_PROXY' "$root/build/docker/devcontainer/Dockerfile" >/dev/null; then
	echo "FAIL: (4) the Dockerfile declares an ARG or ENV that carries the apt proxy" >&2
	fail=1
fi
[ "$fail" = 0 ] && echo "devcontainer-goproxy: all checks pass"
exit "$fail"
