#!/usr/bin/env bash
# ci-docker-config.sh <registry-host>
#
# #2896: makes a per-build Docker config under RUNNER_TEMP that carries the
# LAN registry credential (REGISTRY_USER / REGISTRY_PASSWORD from the env)
# without a registry login command, and prints its directory on stdout. The
# directory links the runner's contexts/ and buildx/ and names the current
# Docker context, so a command run with DOCKER_CONFIG set to it reaches the
# same daemon and builder. The caller removes the directory when done.
# Nothing here is committed: the host and credential come from the env.
set -euo pipefail

registry=${1:?usage: ci-docker-config.sh <registry-host>}

dir=$(mktemp -d "${RUNNER_TEMP:?RUNNER_TEMP is not set}/docker-config.XXXXXX")
trap 'rm -rf "$dir"' ERR

docker_ctx=$(docker context show)
docker_home=${DOCKER_CONFIG:-$HOME/.docker}
for d in contexts buildx; do
	if [ -d "$docker_home/$d" ]; then
		ln -s "$docker_home/$d" "$dir/$d"
	fi
done

json='' sep=''
if [ "$docker_ctx" != default ]; then
	json="\"currentContext\": \"$docker_ctx\"" sep=', '
fi
if [ -n "${REGISTRY_USER:-}" ] && [ -n "${REGISTRY_PASSWORD:-}" ]; then
	auth=$(printf '%s:%s' "$REGISTRY_USER" "$REGISTRY_PASSWORD" | base64 | tr -d '\n')
	json="$json$sep\"auths\": {\"$registry\": {\"auth\": \"$auth\"}}"
fi
if [ -n "$json" ]; then
	(umask 077 && printf '{%s}\n' "$json" > "$dir/config.json")
fi

trap - ERR
printf '%s\n' "$dir"
