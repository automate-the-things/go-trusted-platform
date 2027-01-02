# go-trusted-platform

![Trusted Platform Logo](assets/logo.svg)

The `Trusted Platform` is _platform software_ and tooling with a "batteries included" approach to building trusted, confidential computing platforms and networks.


## Status

The project is in alpha: every version tag so far is an `-alpha`, and interfaces and configuration can still change between them. [ROADMAP.md](ROADMAP.md) lists what is complete and what remains; [docs/SPEC.md](docs/SPEC.md) gives the status of each feature.


## Overview

The `Trusted Platform` uses a [Trusted Platform Module (TPM)](https://en.wikipedia.org/wiki/Trusted_Platform_Module), [Secure Boot](https://en.wikipedia.org/wiki/UEFI), and a provided [Certificate Authority](https://en.wikipedia.org/wiki/Certificate_authority) to establish a Platform Root of Trust for Storage & Reporting, perform Local and [Remote Attestation](https://tpm2-software.github.io/tpm2-tss/getting-started/2019/12/18/Remote-Attestation.html), encryption, signing, x509 certificate management, data integrity, intrusion detection, licensing, device provisioning and more.

A device without a TPM, such as a microcontroller, identifies itself with [DICE](https://trustedcomputinggroup.org/work-groups/dice-architectures/) evidence instead. The firmware that produces the evidence is the separate [trusted-firmware](https://github.com/automate-the-things/trusted-firmware) project; enrolling such a device here is in progress. See [Supported platforms](#supported-platforms).

This software is intended for use by OEM device manufacturers, enterprise administrators, platform administrators and end users, as `Platform Software`, described by the [Trusted Computing Group](https://trustedcomputinggroup.org/), the consortium focused on building specs, use cases, and frameworks for building Trusted Computing platforms.

This software may be used as a program, toolkit, and/or library for building custom platforms and services based on Trusted, Confidential Computing technologies.

The platform embeds go-quicbaas as a library. go-quicbaas embeds go-xkms (keys, CA, attestation) and go-qrdb (the datastore). A deployment grows by adding nodes to its one cluster; go-qrdb places a tenant's data on the nodes its policy names, and a dedicated key machine is a key store that go-xkms reaches by KMIP. The workload model and the Kubernetes entry paths are in [docs/kubernetes/architecture.md](docs/kubernetes/architecture.md).


## Features

Each feature is specified in [docs/SPEC.md](docs/SPEC.md#features) and documented in [docs/](docs/README.md).

- **Certificate Authority** - X.509 PKI with ACME server and client, CRL management and cross-signing
- **Key Management** - PKCS #8, PKCS #11, TPM 2.0 and cloud KMS/HSM key storage (PKCS #8 and TPM 2.0 are in the default build; [build options](docs/configuration/build-tags.md) add the others)
- **TPM 2.0** - Hardware-backed keys, attestation, sealing and device identity
- **Web Services** - HTTP/1-3, TLS 1.3, REST API, WebAuthn/FIDO2, and OAuth2/OIDC/JWT authentication
- **SDN Controller** - OVS/OpenFlow; a switch port is opened to a network zone on the device's certificate (IDevID)
- **DNS Server** - Authoritative DNS with DNSSEC signing and DANE (TLSA) records, set in the configuration
- **Compute Orchestration** - QEMU/KVM VMs with automatic vTPM provisioning, podman containers, and optional AWS, Azure and GCP providers
- **Multi-Tenancy** - Per-tenant network isolation with VLAN enforcement
- **Secure Boot** - UEFI Secure Boot with custom key enrollment and binary signing
- **Factory Image** (in progress) - An encrypted, signed-boot platform install on a card for devices that cannot boot an ISO, such as a Raspberry Pi; see [docs/factory-image/](docs/factory-image/)
- **DICE Device Attestation** (in progress) - Identity and attestation for devices without a TPM, on any architecture trusted-firmware supports: Arm Cortex-M, ESP32 (RISC-V and Xtensa) and AVR; see [docs/firmware/avr-attestation.md](docs/firmware/avr-attestation.md)

### Planned capabilities

These are designed but not implemented:

- **P2P network (letstrust.net)** - The platform's control plane on attested nodes run by many operators: the free tier of LetsTrust. The plan is in [docs/p2p/](docs/p2p/README.md).
- **Android** - Android support, GrapheneOS first, with secure OTA updates. The design is in [docs/firmware/android.md](docs/firmware/android.md).


## Supported platforms

### Hosts that run the platform

| Architecture | Root of trust | Status |
|---|---|---|
| x86_64 | TPM 2.0 | Installed from the ISO |
| arm64 | TPM 2.0 | The binaries build with `make build-arm64`. The Raspberry Pi [factory image](docs/factory-image/) is in progress |

There is no RISC-V build of the platform itself. AMD SEV-SNP and Intel TDX confidential nodes are planned.

### Devices the platform attests

A device without a TPM runs [trusted-firmware](https://github.com/automate-the-things/trusted-firmware), which measures its application and signs DICE evidence. That project owns the firmware, the boards and their secure boot; its [SPEC](https://github.com/automate-the-things/trusted-firmware/blob/main/docs/SPEC.md) has the status of each board.

| Architecture | Parts | Firmware status |
|---|---|---|
| Arm Cortex-M, with TrustZone-M on the Cortex-M33 parts | STM32H5, RP2350, nRF54L15, MCXN947, i.MX 95 (Cortex-M7) | In progress |
| ESP32, RISC-V and Xtensa | ESP32-P4 (RISC-V) first | In progress |
| AVR | ATmega2560; ATmega328P with a secure element; ATmega32U4, which signs its measurement but has no DICE certificate | Shipped |

On the platform side, a device profile records the DICE device id, the expected firmware hash and the device class. Enrollment does not use them yet: the ACME `device-attest-01` challenge is not offered until the DICE verifier arrives with a later go-quicbaas SDK.

Arm TrustZone-A (OP-TEE) is in progress in trusted-firmware and go-enclave. This repository has no TrustZone code.


## Multi-Protocol API

All platform services are exposed via multiple protocols for seamless integration across different clients and use cases:

| Protocol | Transport | Port | Use Case |
|----------|-----------|------|----------|
| REST | HTTPS | 8443 | Web clients, external systems |
| gRPC | TCP | 10443 | High-performance service-to-service |
| QUIC | UDP | 9444 | Low-latency, mobile clients |
| MCP | HTTP | 9445 | AI/LLM tool integration |
| Unix | Socket | /run/platformd.sock | Local IPC, CLI |

These are the defaults of `platformd serve`, overridable with `--rest-port`, `--grpc-port`, `--quic-port`, and `--mcp-port`. Each of these listeners binds `127.0.0.1` unless its `--<transport>-bind-host` flag or `daemon.<transport>.bind-host` key names another address (see [docs/daemon/cli.md](docs/daemon/cli.md)).

When the configuration has a `webservices` section, as the single-node profile does, the web service serves REST on its own `tls-port` and `--rest-port` does not apply. A web service with no `bind-host` listens on every interface.

The protocols share the same services, but some operations are not available on every protocol; [docs/daemon/cli.md](docs/daemon/cli.md) lists differences. The platform daemon starts the protocol servers that your configuration and flags enable.


## Install

The platform is installed from an ISO that you build from a clone of this repository, on a 64-bit x86 Debian based operating system. The installer includes the platform software and automates custom Secure Boot key enrollment, binary signing, TPM 2.0 provisioning and LUKS full disk encryption.

Install Go first (the version is in [go.mod](go.mod)), then run these commands in the root of the repository:

```bash
# Install the packages the build needs (uses sudo and apt)
make init

# Build the static platform binaries into bin/
make build
```

The ISO includes the web console, which is built in the `trusted-platform-console` repository. Put its bundle, `public_html.tar.gz` or a `public_html/` directory, in the root of this repository, then build the ISO:

```bash
# Build the installer ISO bin/trusted-platform.iso with bin/platformctl
make isos
```

[docs/installer/iso-building.md](docs/installer/iso-building.md) describes the ISO options, and the [Reference Architecture](docs/architecture/reference.md) describes the components and how they are configured.

### Core dependencies

* [Linux](https://www.debian.org/)
* [Make](https://www.gnu.org/software/make/)
* [Golang](https://go.dev/)
* [Trusted Platform Module](https://trustedcomputinggroup.org/resource/trusted-platform-module-tpm-summary/)
* [Docker](https://www.docker.com/get-started/)
* [Buildkit](https://docs.docker.com/build/buildkit/)

### Optional dependencies

* [SoftHSM](https://www.opendnssec.org/softhsm/)
* [NitroKey](https://www.nitrokey.com/products/nitrokeys)
* [YubiKey](https://www.yubico.com/)
* [YubiHSM](https://www.yubico.com/products/hardware-security-module/)
* Other PKCS #11 HSM

> A FIPS deployment needs a token that has its own FIPS 140 validation.

`make build WITH_FIPS=1` builds the FIPS binaries. Built on the Go Cryptographic
Module v1.26.0, NIST certificate 5581, run in its approved mode. See
[FIPS mode](docs/fips/user.md).

### Supported operating systems

* [Debian](https://www.debian.org/)
* [Alpine](https://www.alpinelinux.org/)


## Quick start

Run these commands in the root of the repository after `make build`. The single-node profile is for a dedicated host with a TPM 2.0 at `/dev/tpmrm0`: it configures the network of the host and writes to `/var/lib/trusted-platform`, `/etc/trusted-platform` and `/var/log/trusted-platform`.

```bash
# Copy the single-node profile, then edit it for your host: the header of
# the file lists the values to change (domain, hostname, network interface, ...)
cp configs/platform/templates/single-node/default.yaml config.yaml

# Initialize the platform and start the daemon; it stays in the foreground
sudo ./bin/platformd --config config.yaml --init serve --enable-mtls

# In a second terminal, use the CLI to manage the platform. The daemon runs as
# root, so only root can open its socket (/run/platformd.sock)
sudo ./bin/platformctl status
sudo ./bin/platformctl ca info
sudo ./bin/platformctl tpm info
```

If you add a `barrier` section to the configuration, the daemon waits at its first start until you initialize it:

```bash
# Both PINs are required. The bundle holds the administrator's certificate and
# private key, and is returned only once
sudo ./bin/platformctl init --so-pin <so-pin> --user-pin <user-pin> --admin-bundle admin.pem
```

Keep the user PIN: with the default barrier strategy you unseal with it after each restart, as described in [docs/barrier/user.md](docs/barrier/user.md#unsealing-after-a-restart).

The REST API is described in [docs/web/api.md](docs/web/api.md).


## Configuration

Copy a deployment profile (single-node, dedicated, high-availability) from [`configs/platform/templates/`](configs/platform/templates/README.md) to `./config.yaml` (where you will run the `platformd` binary). Edit the configuration file according to your environment and requirements. The daemon's flags and keys are in [docs/daemon/configuration.md](docs/daemon/configuration.md).

For local web console work, [`configs/platform/standalone/web-test.example.yaml`](configs/platform/standalone/web-test.example.yaml) starts platformd on a swtpm socket (`/tmp/swtpm/swtpm.sock`) with in-memory quicbaas and REST on 8443. `make config` copies it to `pkg/config.yaml`.

### Build and test inputs

`make` reads these inputs. Set one on the command line, for example `make integration-test IT_MEMORY=8g`, or in the environment.

| Input | Default | What it sets |
|---|---|---|
| `WITH_*` | per feature | The optional features of a build; [docs/configuration/build-tags.md](docs/configuration/build-tags.md) lists each one with its default |
| `GO_BUILD_TAGS` | empty | Extra Go build tags, space separated, added to the tags of the `WITH_*` inputs |
| `APT_PROXY` | empty | The apt HTTP proxy of image builds |
| `GO_BUILD_PROXY` | empty | The Go module proxy of the devcontainer image builds |
| `MODULE_ENV_FILE` | `.devcontainer/.env` | A `KEY=value` file with the credentials for module downloads in image builds |
| `IT_IMAGE` | `go-trusted-platform-it:local` | The integration test image |
| `IT_PREBUILT` | empty | Set to `1`, `make integration-test` uses an `IT_IMAGE` that is already built |
| `IT_PROJECT` | `go-trusted-platform-it` | The compose project of the integration tests |
| `IT_MEMORY` | `16g` | The memory limit of the integration test container |
| `CI_CGROUP_PARENT` | `ci.slice` | The cgroup parent of the test containers; set it empty on a host with no `ci.slice` |
| `COVERAGE_THRESHOLD` | `80` | The coverage threshold, in percent |
| `GOLANGCI_LINT_TIMEOUT` | `45m` | The time limit of golangci-lint |

The toolchain service in [`compose.yaml`](build/docker/devcontainer/compose.yaml) reads these from the environment:

| Input | Default | What it sets |
|---|---|---|
| `GO_TRUSTED_PLATFORM_TOOLCHAIN_TAG` | `latest` | The tag of the toolchain image |
| `GO_TRUSTED_PLATFORM_UID`, `GO_TRUSTED_PLATFORM_GID` | `10001` | The user and group of the container |
| `GO_TRUSTED_PLATFORM_MODCACHE_VOLUME` | `go-trusted-platform-toolchain-mod` | The volume with the Go module cache |


## SDK Integration

Use the Go SDK to integrate platform services into your applications. This program connects to the daemon's Unix socket, so run it as the user of the daemon (root):

```go
package main

import (
	"context"
	"fmt"
	"log"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	// Each protocol is registered by importing its transport package
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
)

func main() {
	ctx := context.Background()

	client, err := platform.NewClient(ctx,
		platform.WithUnixSocket("/run/platformd.sock"),
		platform.WithOnlyProtocol(platform.ProtocolUnix))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	status, err := client.Daemon().GetStatus(ctx, &platformv1.GetStatusRequest{})
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Println(status.GetStatus())
}
```

To connect via REST, gRPC, QUIC or MCP, import that transport package and use its options, for example `platform.WithGRPCAddr("localhost:10443")` with `platform.WithTLSConfig(tlsConfig)`.

For detailed SDK documentation, see [docs/sdk/](docs/sdk/architecture.md).


## Vulnerabilities

[CVE-2023-1017](https://nvd.nist.gov/vuln/detail/cve-2023-1017) and [CVE-2023-1018](https://nvd.nist.gov/vuln/detail/cve-2023-1018) are in the TPM 2.0 reference implementation, so a TPM whose firmware is built from it can be affected. The fix is a firmware update from the TPM vendor.

The platform does not detect either one. `platformctl tpm info` prints the TPM's manufacturer and firmware version; compare them with the vendor's advisory. [docs/tpm/security.md](docs/tpm/security.md) describes both vulnerabilities.


## Documentation

- [Documentation Hub](docs/README.md) - Complete documentation index
- [Specification](docs/SPEC.md) - What the platform does, feature by feature
- [Roadmap](ROADMAP.md) - Complete vs remaining to the release candidate
- [Architecture](docs/architecture/) - System design and security model
- [Reference standards](docs/reference/README.md) - The standards the platform follows, with the packages that implement them


## Development

The [Makefile](Makefile) builds and tests the project; [docs/configuration/build.md](docs/configuration/build.md) describes its targets and build options.

```bash
# Format, lint and run the unit tests
make fmt
make lint
make test

# Run the tests of one package
make test-pkg PKG=./pkg/metrics/
```


## Sponsors

|  |  |
| ------- | ----- |
| <img src="https://www.nitrokey.com/sites/all/themes/nitrokey/logo.svg" width="64">| Thanks for 3 NitroKey HSM 2 devices to assist in PKCS #11 & Raft development! |


## Support

A [Discord server](https://discord.gg/TuJex32b) has been created for community support.

To fund the project, use [GitHub Sponsors](https://github.com/sponsors/jeremyhahn).


## License

The Trusted Platform is dual-licensed: under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`; no later version applies), or under a [commercial license](LICENSE-COMMERCIAL.md).
