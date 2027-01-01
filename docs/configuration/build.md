# Build Docs

> **Status: REFERENCE** · Last verified: 2026-12-27
> Building the go-trusted-platform binaries and the installer ISO from source.

## Binary Architecture

go-trusted-platform builds seven binaries, one per directory under `cmd/`:

| Binary | Purpose | Commands |
|--------|---------|----------|
| `platformd` | Daemon server | serve, version |
| `gatewayd` | Edge gateway daemon | serve, service, version |
| `platformctl` | CLI operations | firstboot + all operational commands |
| `platform-initrd` | Initramfs boot | boot, recovery, version |
| `platform-login` | Login with a hardware key at a node's screen, started by getty; built with `platform-initrd` | none |
| `pxeboot` | PXE boot server (DHCP, TFTP, HTTP), the entrypoint of its container image | flags only |
| `deployer-pin` | Captures SSH host keys and pins them against fingerprints the operator verified | flags only |
| `deploy-agent` | QUIC deploy agent on a deploy target ([bootstrap/remote-deploy.md](../bootstrap/remote-deploy.md)) | flags, and `csr` |

**Note**: `firstboot` runs via `platformctl` after switch_root (when the real filesystem is mounted), not in platform-initrd. This keeps platform-initrd minimal for initramfs size constraints.

## Bare Metal Builds

### System Requirements

* [Debian](https://www.debian.org/) based distro
* [Make](https://www.gnu.org/software/make/)
* [Golang](https://go.dev/)
* [Trusted Platform Module](https://trustedcomputinggroup.org/resource/trusted-platform-module-tpm-summary/)
* [QEMU / KVM](https://www.qemu.org/)
* [Docker](https://www.docker.com/get-started/)

### Optional

* [SoftHSM](https://www.opendnssec.org/softhsm/)
* [NitroKey](https://www.nitrokey.com/products/nitrokeys)
* [YubiKey](https://www.yubico.com/)
* [YubiHSM](https://www.yubico.com/products/hardware-security-module/)
* Other PKCS #11 HSM

    A FIPS deployment needs a token that has its own FIPS 140 validation.

### Makefile

Every target writes to `bin/`.

| Target | Description |
|--------|-------------|
| `make build` | Build platformd, platformctl, gatewayd and deployer-pin as fully static binaries (`CGO_ENABLED=0`); `platformctl-static` is a copy of platformctl |
| `make build-debug` | Build platformd and platformctl static and unoptimized, for a debugger (`CGO_ENABLED=1`) |
| `make build-no-web` | Skip the web asset step and build the `make build` binaries dynamically linked (`CGO_ENABLED=1`) |
| `make build-arm64` | Build platformd, platformctl and `platformctl-static` for linux/arm64 into `bin/aarch64/` |
| `make build-gatewayd` | Build gatewayd only |
| `make build-deployer-pin` | Build deployer-pin only |
| `make build-deploy-agent` | Build deploy-agent, which `make build` does not |
| `make platform-initrd` | Build static platform-initrd (boot/recovery only) |
| `make binaries` | Build the `make build` binaries plus platform-initrd |
| `make rpi-binaries` | Build the `make build-arm64` binaries plus platform-initrd and gatewayd for linux/arm64 into `bin/aarch64/` |

`WITH_PKCS11=1` adds the PKCS #11 key backend, which needs cgo.
[build-tags.md](build-tags.md) lists the build
options.

The [trusted-platform-builder](../../build/docker/trusted-platform-builder)
container images are build environments on [Debian](https://www.debian.org/)
(`Dockerfile-debian`, glibc) and [Alpine Linux](https://www.alpinelinux.org/)
(`Dockerfile-alpine`, [musl libc](https://musl.libc.org/)): the toolchain and a
copy of the checkout. `make docker-builder-load` builds both for amd64 and
arm64 and compiles nothing in them. `make release-binaries` copies platformd
out of each image's copy of the checkout, so it finds only a platformd that the
checkout held when the image was built.

### CI Stage Targets

CI runs its stages through `make` targets. In the full tier it runs
`make security-novuln`, which is `make security` without govulncheck, and
`make vuln` in a job of its own. [test/integration.md](../test/integration.md#ci)
lists the jobs and tiers.

| Target | Stage |
|--------|-------|
| `make build` | Build platformd, platformctl, gatewayd and deployer-pin |
| `make test` | Unit tests |
| `make integration-test` | Integration suites in the devcontainer ([test/integration.md](../test/integration.md)) |
| `make security` | gosec, govulncheck, `go mod verify`, trivy fs |
| `make deps-check` | Latest-version check |

`make vuln`, the govulncheck step of `make security`, scans every package of
each module in `GOVULN_MODULES` (`.` and `sdk/go`). It first runs
`govulncheck -scan package`, which reports the vulnerable packages the code
imports. When every one of them is in the `GOVULN_ALLOW` allowlist, the module
passes: a called vulnerability is always an imported one. Otherwise it runs the
symbol scan (`-scan symbol`), which builds the call graph and fails the target
on any called vulnerability outside the allowlist. If either scan cannot complete, the target fails.

`make deps-check` runs `scripts/depscheck` over `go.mod` and `sdk/go/go.mod`.
It fails when a direct `require` or a version `replace` is behind its latest
version and the line has no comment, trailing or directly above, naming the
reason. A first-party module's latest is its highest tag
including `-alpha`, the version `make deps-latest` moves to; a third-party
require's is the go command's
`go list -m -u` update. When that update was released less than 7 days ago
the lag is reported on stdout as `fresh:` and does not fail; at 7 days, or
when `go list` prints no release time, it fails as above. It exits 2 when a
latest version cannot be looked up, `GOPROXY=off` included, rather than pass.

## Install

Build a UEFI-bootable `trusted-platform.iso` with the in-CLI builder:

```bash
make build
bin/platformctl iso create --output bin/trusted-platform.iso
```

`platformctl iso create` downloads Alpine, generates Secure Boot keys (or
reuses existing ones), customizes the image with the `platformd` beside
`platformctl` and the selected TPM/LUKS/FIDO2/FIPS options, and writes an ISO
that boots on UEFI only, from optical media or a USB disk. Pass
`--platform-type client` for a workstation image or
`--platform-type server` (default) for a server image. See
`bin/platformctl iso create --help` for all flags. `make isos` runs the
command above.
