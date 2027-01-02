# go-trusted-platform devcontainer: one Dockerfile, the shipped stages built
# FROM base-os (handbook devcontainer.md §1).
#
#   tools-fetch  build-only: govulncheck and trivy, built from source into /out
#                (the only stage that reaches github.com)
#   tools-bin    scratch + /out: the tools image, content-addressed by
#                scripts/tool-pins.sh (`make -s tools-image`); CI publishes it
#                and the toolchain build takes it as the named build context
#                `tools` (#3134)
#   swag         build-only: swag (integration only) into /out-integration
#   buf          build-only: buf (toolchain only) into /out-buf
#   modules      build-only: the module caches of the root module, sdk/go and
#                the build/tools-src tool modules, fetched with the forge
#                credentials
#   base-os      the Go toolchain, the C toolchain cgo and -race need, the
#                OpenSSL headers the TPM simulator compiles against, a non-root
#                user, an empty /gocache and an empty /gomodcache mount point
#   base         base-os + the verified module cache; GOPROXY=off (integration
#                only)
#   modcache     scratch + the modules stage's verified /gomodcache: the module
#                cache image, keyed like the CI module cache volume
#                (`make -s modcache-image`); scripts/in-toolchain-image.sh
#                fills a cold volume from it, never from a module proxy (#3134)
#   toolchain    base-os + every tool the Makefile calls, and no module cache:
#                it is mounted read-only at /gomodcache at run time
#                (scripts/in-toolchain-image.sh), so `trivy image` never scans
#                third-party fixtures in it. `make build`, `make test`,
#                `make security` and `make deps-check` run here, in CI too.
#   integration  base + the integration suite's system packages (swtpm,
#                tpm2-tss, Open vSwitch, qemu, cryptsetup, the ISO and
#                initramfs tools) and the source at /workspace. `make integration-test` runs it under the
#                privileged compose service (compose.yaml beside this file).
#   integration-legs
#                integration + a warm build cache: everything a suite run
#                compiles, compiled once into /gocache. The image the suites run
#                in; `trivy image` scans integration, which it leaves unchanged.
#
# Build with `make docker-build` (both images) or `make build-devcontainer`
# (the integration image as trusted-platform-dev:latest): they pass GO_IMAGE
# from scripts/tool-pins.sh, the one pin file the Makefile also reads, and the
# forge credentials as the gomodauth BuildKit secret. GO_IMAGE has no default
# here, so a build that bypasses the pin file fails instead of drifting.
# Requires BuildKit.
#
# The build context is the repository root, filtered by the root .dockerignore.
# A CI runner reaches its Docker daemon through a socket, so a bind mount would
# resolve on the daemon's host, where the checkout does not exist: integration
# bakes the source in, and CI copies the checkout into a toolchain container
# (scripts/in-toolchain-image.sh) instead of mounting it.
#
# Debian, not Alpine (devops.md §9a): the integration suite needs Debian's
# swtpm, tpm2-tss, Open vSwitch and qemu packages, and the cgo TPM simulator
# links glibc.

ARG GO_IMAGE
# Build-time module and tool downloads go through https://proxy.golang.org, or
# the caller's proxy, which reaches each fetching RUN only as the BuildKit
# secret goproxy (devcontainer.md §4): never a build argument or ENV, which
# BuildKit records in the image history and config.

# ---------------------------------------------------------------------------
# The tools image's inputs (#3134). No other stage builds FROM or copies from
# tools-fetch: the toolchain stage copies trivy and govulncheck from the named
# build context `tools`, which `make docker-build-toolchain` always passes (a
# directory unpacked from the tools image, `make -s tools-image`). CI pulls
# that image by digest, so a CI toolchain build never curls github.com; only
# `make docker-build-tools` (toolchain-image.yml on main, the hosted toolchain
# job, a developer host) builds this stage. golangci-lint, actionlint and
# gosec are not here: the Makefile builds each from its build/tools-src module,
# whose cache the modules stage downloads.
FROM ${GO_IMAGE} AS tools-fetch
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOBIN=/out
COPY scripts/tool-pins.sh /tmp/tool-pins.sh
RUN --mount=type=secret,id=goproxy \
    set -eu; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    . /tmp/tool-pins.sh; \
    go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"; \
    mkdir /tmp/trivy; \
    cd /tmp/trivy; \
    go mod init trivy-build; \
    for attempt in 1 2 3; do \
      go get "github.com/aquasecurity/trivy/cmd/trivy@${TRIVY_VERSION}" "golang.org/x/net@${XNET_VERSION}" && break; \
      [ "$attempt" -lt 3 ] || exit 1; \
      echo "trivy: go get attempt ${attempt} failed; retrying" >&2; sleep 10; \
    done; \
    go install -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION#v}" github.com/aquasecurity/trivy/cmd/trivy; \
    cd /; \
    rm -rf /tmp/trivy

# The tools image: the binaries alone, so `make docker-build-toolchain` unpacks
# /out from it into the `tools` build context.
FROM scratch AS tools-bin
COPY --from=tools-fetch /out/ /out/

# swag builds from its build/tools-src module: `go install swag@version` would
# link the stale dependencies swag's own go.mod requires, which the image's
# trivy gate reports (#933). The integration image alone carries it.
FROM ${GO_IMAGE} AS swag
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY build/tools-src/swag/ /tmp/tools-src/swag/
RUN --mount=type=secret,id=goproxy \
    set -eu; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    go build -C /tmp/tools-src/swag -mod=readonly -trimpath \
      -o /out-integration/swag github.com/swaggo/swag/cmd/swag

# buf, for `make check-proto-breaking` in the toolchain image: built from its
# build/tools-src module, as swag is. It is installed under its version, read
# from that go.mod, at the path the Makefile's BUF_BAKED names.
FROM ${GO_IMAGE} AS buf
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY build/tools-src/buf/ /tmp/tools-src/buf/
RUN --mount=type=secret,id=goproxy \
    set -eu; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    version="$(go list -C /tmp/tools-src/buf -mod=readonly -m -f '{{.Version}}' github.com/bufbuild/buf)"; \
    go build -C /tmp/tools-src/buf -mod=readonly -trimpath \
      -o "/out-buf/buf-${version:?}/buf" github.com/bufbuild/buf/cmd/buf

# ---------------------------------------------------------------------------
# github.com/jeremyhahn/* modules resolve from the forge through git, which the
# golang bookworm image carries.
FROM ${GO_IMAGE} AS modules
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOMODCACHE=/gomodcache
WORKDIR /src

# Download the module caches in their own layer. Credentials for the project
# forge arrive as the optional gomodauth BuildKit secret (the K=V lines of
# .devcontainer/.env), mounted for this RUN only: sourced, never written to a
# layer or a command line. With no secret, modules resolve from the public
# proxy, so a module only the forge serves fails the build here, loudly.
# sdk/go is copied because the root go.mod replaces it with ./sdk/go.
# The cache is opened for reading by any uid (the toolchain image runs as the
# invoking user) in this same RUN, while its files are still in the layer
# being written. A chmod -R in a later layer copies every file of the cache up
# into a new layer: 107 s on one runner and 1468 to 2287 s on another
# (go-trusted-platform run 70307, CA m1594). COPY --from keeps the modes.
COPY go.mod go.sum ./
COPY sdk/go/go.mod sdk/go/go.sum ./sdk/go/
COPY build/tools-src/ ./build/tools-src/
RUN --mount=type=secret,id=gomodauth --mount=type=secret,id=goproxy \
    set -eu; \
    GO_BUILD_PROXY="$(cat /run/secrets/goproxy 2>/dev/null || :)"; \
    GOPROXY="${GO_BUILD_PROXY:-https://proxy.golang.org}"; export GOPROXY; \
    if [ -s /run/secrets/gomodauth ]; then \
      set -a; . /run/secrets/gomodauth; set +a; \
      echo "==> go mod download: Gitea module credentials mounted"; \
    else \
      echo "==> go mod download: no module credentials mounted; github.com/jeremyhahn/* resolves from the public proxy only"; \
    fi; \
    go mod download; \
    (cd sdk/go && go mod download); \
    for d in build/tools-src/*/; do (cd "$d" && go mod download); done; \
    chmod -R a+rX /gomodcache
RUN set -eu; \
    go mod verify; \
    (cd sdk/go && go mod verify)

# ---------------------------------------------------------------------------
# The module cache image (#3134): the modules stage's verified cache alone,
# tagged `make -s modcache-image` (the CI module cache volume's key, a sha256
# over the go.sum files). CI publishes it; scripts/in-toolchain-image.sh copies
# it into a cold go-trusted-platform-ci-mod-<key> volume and verifies it there
# with GOPROXY=off and no network, so no job step fetches a module.
FROM scratch AS modcache
COPY --from=modules /gomodcache /gomodcache

# ---------------------------------------------------------------------------
FROM ${GO_IMAGE} AS base-os
ARG DEBIAN_FRONTEND=noninteractive
# GOTOOLCHAIN=local: a go.mod asking for a newer Go fails instead of
# downloading one. CGO for -race and the TPM simulator.
ENV GOTOOLCHAIN=local \
    CGO_ENABLED=1 \
    GOFLAGS=-mod=readonly \
    GOMODCACHE=/gomodcache \
    GOCACHE=/gocache
# cpio: pkg/diskimage/netboot repacks its installer initramfs with it.
# libssl-dev: go-tpm-tools' simulator compiles the reference TPM against
# OpenSSL (#149).
# APT_REFRESH keys the apt layer, which BuildKit would otherwise cache forever.
# `make docker-build` (CI's image job) passes a sha256 over the amd64 and arm64
# Packages index sums in the InRelease files of bookworm, bookworm-updates and
# bookworm-security (scripts/apt-refresh-key.sh, ruling 676), so the layer is
# rebuilt whenever Debian publishes a package, but not when it only re-signs
# InRelease with a new Date:, and `apt-get upgrade` takes Debian's fixes before `trivy image`
# scans for them (libexpat CVE-2025-59375 / CVE-2026-77214, PR #991). The dated
# default applies only to a build that passes nothing. A new key rebuilds this
# layer and, through FROM base-os, every apt layer of toolchain and integration.
ARG APT_REFRESH=2026-10-22
# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    set -eu; \
    echo "apt refresh: ${APT_REFRESH}"; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
      build-essential pkg-config libssl-dev openssl ca-certificates \
      git make cpio xz-utils zstd file; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10001 dev; \
    useradd -m -u 10001 -g dev -d /home/dev dev; \
    install -d -m 0755 -o 10001 -g 10001 /src \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy
# Open the (empty) build cache for writing to any uid. /gomodcache is only an
# empty mount point here: base copies the verified module cache into it, and a
# toolchain container gets it as a read-only volume (scripts/in-toolchain-image.sh
# v6). The race-instrumented standard library is not pre-built here: it cost
# 11 minutes of every uncached image build (CA m639), and the race job builds
# it on first use.
RUN install -d -m 0777 /gocache && install -d -m 0755 /gomodcache

# ---------------------------------------------------------------------------
# base-os + the verified module cache, for integration only. The modules stage
# opened the cache for reading by any uid.
FROM base-os AS base
COPY --from=modules /gomodcache /gomodcache
# Nothing fetches a module at run time (devcontainer.md §4).
ENV GOPROXY=off

# ---------------------------------------------------------------------------
# No module cache in this image (DS-11241): `trivy image` scans the toolchain
# image before it is published, with secret scanning on, and the test fixtures
# and sample keys of third-party modules in a baked cache read as secrets and
# refused the publish. scripts/in-toolchain-image.sh mounts the cache read-only
# at /gomodcache at run time, from a volume keyed by the go.sum files.
FROM base-os AS toolchain
ARG DEBIAN_FRONTEND=noninteractive
# Nothing fetches a module at run time (devcontainer.md §4); a bridge stage of
# scripts/in-toolchain-image.sh reopens GOPROXY for itself.
ENV GOPROXY=off
# GOTMPDIR: the go command's work directory ($WORK: every compiled package and
# linked test binary of a run) goes beside the build cache, on disk, wherever
# that cache is mounted. Under the default it lands in the size-capped /tmp
# tmpfs, which `make test` over the whole tree overflows (#933). testing's
# t.TempDir() follows GOTMPDIR, so test directories land on /gocache, which any
# uid can write and is not sticky: a test that needs a private ancestor chain
# makes its directory under os.TempDir() instead (cmd/deployer-pin
# privateTempDir).
# TMPDIR: the linker does not follow GOTMPDIR. An external (cgo) link writes
# its objects under os.MkdirTemp("", "go-link-") (cmd/link hostlinksetup), and
# `make test` links one test binary per CPU at once, so in /tmp those overflow
# it too (#933). /var/tmp is on disk and, like /tmp, sticky under root-owned
# ancestors, so os.TempDir() still passes deployer-pin's ancestor check, and
# it is short enough for the Unix socket paths tests bind under it.
# TRIVY_CACHE_DIR: trivy's vulnerability DB (1.6 GB unpacked) and its scan cache
# go beside the build cache too, for every trivy run in this image (`make
# trivy`, CI's `trivy image`). Under the default, $HOME/.cache/trivy, the DB
# lands in /tmp beside the module cache CI's security step downloads, and the
# two overflow it (#933).
ENV HOME=/tmp \
    GOTMPDIR=/gocache \
    TMPDIR=/var/tmp \
    TRIVY_CACHE_DIR=/gocache/trivy
# python3-yaml: pkg/arch runs the workflow templates' own test scripts, and one
# of them reads the workflow files as YAML.
# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends bash curl jq python3-yaml shellcheck; \
    rm -rf /var/lib/apt/lists/*; \
    git config --system --add safe.directory '*' \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy
# `tools` is a named build context, not a stage (#3134): the tools image's
# /out, unpacked by `make docker-build-toolchain`.
COPY --from=tools /out/ /usr/local/bin/
COPY --from=buf /out-buf/ /usr/local/lib/
WORKDIR /src
USER dev:dev

# ---------------------------------------------------------------------------
# The suite runs as root, privileged: it starts Open vSwitch, swtpm and qemu,
# and attaches loopback LUKS2 volumes (docs/test/integration.md). It is the
# devcontainer for interactive work too (`make devcontainer-shell`).
FROM base AS integration
ARG DEBIAN_FRONTEND=noninteractive
ARG TARGETARCH
# The Alpine package index checksum the content tag hashes (ci-standard.md §9,
# scripts/apk-index-sum.sh). This base is Debian, so CI passes `none`; the
# base stage's APT_REFRESH is what rebuilds the packages on a Debian fix.
ARG APK_INDEX_SUM
SHELL ["/bin/bash", "-c"]

# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
# Networking and process tools the suites and the entrypoint call. Every
# package in this stage is one a suite, the runner or a Makefile target run
# here calls: each one more is attack surface the trivy image gate scans (#933).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    curl jq \
    iproute2 iputils-ping dnsutils netcat-openbsd \
    procps psmisc \
    sudo \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# chrony for the ntp suite: platformd renders chrony.conf from the
# integration config's ntp: section and drives chronyc against the chronyd
# the runner starts on it (run-integration-tests.sh start_chronyd).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y chrony \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# TPM 2.0 software stack and swtpm (software TPM).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    tpm2-tools \
    libtss2-dev \
    libtss2-esys-3.0.2-0 \
    libtss2-fapi1 \
    libtss2-mu0 \
    libtss2-rc0 \
    libtss2-sys1 \
    libtss2-tcti-device0 \
    libtss2-tcti-mssim0 \
    libtss2-tcti-swtpm0 \
    libtss2-tcti-tabrmd0 \
    libtss2-tctildr0 \
    swtpm \
    swtpm-tools \
    libtpms0 \
    libtpm2-pkcs11-1 \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# PKCS#11, HSM and smart card tooling; FIDO2 tooling.
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    opensc \
    opensc-pkcs11 \
    libsofthsm2 \
    softhsm2 \
    pcscd \
    libpcsclite-dev \
    libu2f-udev \
    libfido2-dev \
    fido2-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# QEMU and OVMF for the VM-based suites. busybox-static populates the minimal
# initramfs the Secure Boot FIPS-kernel insmod-rejection test uses
# (test/integration/secureboot).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    qemu-system-x86 \
    qemu-utils \
    qemu-efi-aarch64 \
    qemu-system-arm \
    ovmf \
    busybox-static \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# iPXE firmware for the pxe target's platformd: its pxe: overlay
# (test/integration/pxe/platformd-pxe.yaml) sets firmware-dir to /usr/lib/ipxe
# and firmware-offline, so the daemon loads ipxe.efi and undionly.kpxe from
# here and never downloads them from boot.ipxe.org while it starts (#3130).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y --no-install-recommends ipxe \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy \
    && test -s /usr/lib/ipxe/ipxe.efi && test -s /usr/lib/ipxe/undionly.kpxe

# Network virtualization and SDN tooling (Open vSwitch).
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    openvswitch-switch \
    openvswitch-common \
    iptables \
    dnsmasq \
    kmod \
    && rm -rf /var/lib/apt/lists/* && \
    mkdir -p \
      /var/run/openvswitch \
      /var/log/openvswitch \
      /etc/openvswitch \
      /usr/local/var/run/openvswitch \
      /usr/local/var/log/openvswitch \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# ISO building, initramfs and archive tools; LUKS2 for the suites that create
# loopback-backed LUKS2 containers.
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    xorriso \
    grub-efi-amd64-bin \
    grub-common \
    dosfstools \
    mtools \
    squashfs-tools \
    libarchive-tools \
    p7zip-full \
    cryptsetup \
    cryptsetup-bin \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

RUN mkdir -p \
      /var/run/swtpm \
      /var/lib/swtpm \
      /var/log/swtpm && \
    chmod 777 /var/run/swtpm /var/lib/swtpm /var/log/swtpm && \
    echo -e "*\t-\tmemlock\tunlimited" >> /etc/security/limits.conf

# A version inside "$(...)" of an echo cannot fail the build, so the tools are
# looked up first.
RUN echo "=== Installation Verification ===" && \
    for tool in go swtpm qemu-system-x86_64 ovs-vsctl xorriso tpm2_startup cryptsetup; do \
        command -v "$tool" > /dev/null || { echo "$tool is not installed" >&2; exit 1; }; \
    done && \
    echo "Go: $(go version)" && \
    echo "swtpm: $(swtpm --version 2>&1 | head -1)" && \
    echo "QEMU: $(qemu-system-x86_64 --version | head -1)" && \
    echo "OVS: $(ovs-vsctl --version | head -1)" && \
    echo "tpm2_startup: $(command -v tpm2_startup)" && \
    echo "cryptsetup: $(cryptsetup --version)"

# swag generates the Swagger/OpenAPI docs.
COPY --from=swag /out-integration/swag /go/bin/swag
COPY build/docker/devcontainer/swtpm-provision.sh /usr/local/lib/devcontainer/swtpm-provision.sh
COPY build/docker/devcontainer/wait-for.sh /usr/local/lib/devcontainer/wait-for.sh
COPY build/docker/devcontainer/swtpm-instance.sh /usr/local/lib/devcontainer/swtpm-instance.sh
COPY build/docker/devcontainer/entrypoint.sh /usr/local/bin/entrypoint.sh
# compose.yaml's integration service runs it: it replaces /workspace with the
# checkout `make integration-test` streams in, then runs that tree's suite
# runner (#3154).
COPY build/docker/devcontainer/it-source.sh /usr/local/lib/devcontainer/it-source.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# The source, last, so a code change rebuilds only this layer.
# build/docker/devcontainer/run-integration-tests.sh builds from /workspace:
# the integration-legs stage warms its build cache from this copy, and a suite
# run replaces it with the run's own checkout (it-source.sh), so the image's
# tag (`make -s it-image`) hashes the image's inputs and not this tree.
COPY . /workspace
RUN git config --system --add safe.directory '*'
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]

# ---------------------------------------------------------------------------
# The image `make integration-test` and CI's integration legs run (#1119). The
# runner's `warm` mode compiles platformd, platformctl, gatewayd,
# platform-initrd and every suite's test package into /gocache, so each leg
# links and runs instead of compiling the tree from an empty cache. The cache
# is build output, no package: the stage `trivy image` scans is integration.
# The cache mount keeps the last build's cache on the project's BuildKit
# builder, so a build compiles only what its commit changed (warm_build_cache
# in the runner). IT_BUILD_TAGS is the tag set the Makefile passes the runner,
# and GOFLAGS and GOWORK are compose.yaml's integration environment: the cache
# entries a leg finds are the ones its own build asks for only when both match.
#
# A fresh builder (CI makes one per run) starts with an empty cache mount, and
# BuildKit exports no cache mount through --cache-to. The itgocache build
# context seeds it: docker-build-it passes IT_GOCACHE_CONTEXT, a directory of
# Go build cache entries (CI restores one with actions/cache, keyed on go.sum
# and the Go version), as `--build-context itgocache=<dir>`, and the RUN copies
# it into an empty mount. Without it this empty stage is the context, so a
# local build is unchanged. The warm run deletes the entries it did not use.
# The stage holds one file, not none, so the bind mount never sources an empty
# rootfs; a seed is a Go build cache only when it has the cache's README.
FROM scratch AS itgocache
COPY go.sum /no-seed

FROM integration AS integration-legs
ARG IT_BUILD_TAGS
RUN --mount=type=cache,id=go-trusted-platform-it-gocache,target=/buildcache,sharing=locked \
    --mount=type=bind,from=itgocache,target=/seedcache \
    set -eu; \
    : "${IT_BUILD_TAGS:?pass the Makefile TEST_BUILD_TAGS: make docker-build-it}"; \
    if [ -z "$(ls -A /buildcache)" ] && [ -f /seedcache/README ]; then \
      echo "=== Seeding the build cache from the itgocache context: $(du -sh /seedcache | cut -f1) ==="; \
      cp -a /seedcache/. /buildcache/; \
    fi; \
    GOFLAGS="-mod=readonly -buildvcs=false" GOWORK=off \
      bash build/docker/devcontainer/run-integration-tests.sh warm "${IT_BUILD_TAGS}" /buildcache
