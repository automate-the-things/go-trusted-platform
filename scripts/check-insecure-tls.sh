#!/usr/bin/env bash
# scripts/check-insecure-tls.sh: fail on a Go file that switches certificate
# verification off, or dials gRPC in plaintext, outside the two allowlists
# below. make check-insecure-tls runs it.
#
# It searches the current directory for the Go files git knows: the tracked
# ones and new ones that are not ignored. A search that cannot run (no
# repository, a repository git refuses, no PCRE support) fails the check.
set -euo pipefail

red='\033[0;31m'
green='\033[0;32m'
cyan='\033[0;36m'
bold='\033[1m'
reset='\033[0m'

# search PATTERN sets matches to the file:line:text of every match. git grep
# ends 1 when nothing matches and above 1 when it could not search.
search() {
	local rc=0
	matches=$(git grep --untracked -nP -e "$1" -- '*.go') || rc=$?
	if [ "$rc" -gt 1 ]; then
		printf '%b\n' "${red}${bold}✗ git grep could not search for $2 (exit $rc)${reset}" >&2
		exit "$rc"
	fi
}

# drop ARGS... removes the lines grep matches; removing every line is fine.
drop() {
	grep -v "$@" || [ "$?" -eq 1 ]
}

# drop_comments removes the lines that are only a // comment.
drop_comments() {
	drop -P '^[^:]+:[0-9]+:[[:space:]]*//'
}

# Every allowlisted file below is a CAPTURE-ONLY dial: it exchanges no
# application data, and a real trust decision is made afterwards from
# the captured certificate. pkg/app/nts_provision.go is the NTS-KE
# inspection dial to 127.0.0.1 — the renewal sweep must read the
# certificate chronyd actually serves even while it is still the
# self-signed bootstrap one, then verifies it against the platform CA
# roots in ntsServedCertInvalid. See docs/ntp/architecture.md §3.
printf '%b\n' "${cyan}${bold}→ Checking InsecureSkipVerify allowlist...${reset}"
search 'InsecureSkipVerify[[:space:]]*:[[:space:]]*true' InsecureSkipVerify
violations=$(printf '%s\n' "$matches" |
	drop_comments |
	drop 'pkg/bootstrap/virtual_media.go' |
	drop 'pkg/bmc/discovery.go' |
	drop 'pkg/cli/commands/bmc/standalone.go' |
	drop 'test/integration/bmc/harness.go' |
	drop 'pkg/app/nts_provision.go')
if [ -n "$violations" ]; then
	printf '%b\n' "${red}${bold}✗ FORBIDDEN InsecureSkipVerify outside allowlist:${reset}"
	printf '%s\n' "$violations"
	exit 1
fi
printf '%b\n' "${green}✓ InsecureSkipVerify allowlist check passed${reset}"

# Fail-closed transports (#32): plaintext gRPC credentials are allowed
# ONLY for the Unix-domain-socket client transport — filesystem-
# permission-scoped, not network-exposed. Every other use is a
# plaintext network dial and a fail-open regression.
# Allowlist: sdk/go/transport/unix/adapter.go (UDS SDK client). The
# integration UDS dial (test/integration/helpers/mtls.go
# GRPCUnixCredentials) uses credentials/local, which refuses a non-local
# dial, and needs no entry.
printf '%b\n' "${cyan}${bold}→ Checking insecure.NewCredentials allowlist...${reset}"
search 'insecure\.NewCredentials' insecure.NewCredentials
violations=$(printf '%s\n' "$matches" |
	drop_comments |
	drop 'sdk/go/transport/unix/adapter.go')
if [ -n "$violations" ]; then
	printf '%b\n' "${red}${bold}✗ FORBIDDEN insecure.NewCredentials outside the UDS allowlist:${reset}"
	printf '%s\n' "$violations"
	exit 1
fi
printf '%b\n' "${green}✓ insecure.NewCredentials allowlist check passed${reset}"
printf 'check-insecure-tls took %s s\n' "$SECONDS"
