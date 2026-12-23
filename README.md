![Trusted Platform Logo](assets/logo.svg)


## Overview

The `Trusted Platform` is _platform software_ and tooling with a "batteries included" approach to building trusted, confidential computing platforms and networks.

The `Trusted Platform` uses a [Trusted Platform Module (TPM)](https://en.wikipedia.org/wiki/Trusted_Platform_Module), [Secure Boot](https://en.wikipedia.org/wiki/UEFI), and a provided [Certificate Authority](https://en.wikipedia.org/wiki/Certificate_authority) to establish a Platform Root of Trust for Storage & Reporting, perform Local and [Remote Attestation](https://tpm2-software.github.io/tpm2-tss/getting-started/2019/12/18/Remote-Attestation.html), encryption, signing, x509 certificate management, data integrity, intrusion detection, licensing, device provisioning and more.

This software is intended for use by OEM device manufacturers, enterprise administrators, platform administrators and end users, as `Platform Software`, described by the [Trusted Computing Group](https://trustedcomputinggroup.org/), the consortium focused on building specs, use cases, and frameworks for building Trusted Computing platforms.

This software may be used as a program, toolkit, and/or library for building custom platforms and services based on Trusted, Confidential Computing technologies.

The platform embeds go-quicbaas as a library. go-quicbaas embeds go-xkms (keys, CA, attestation) and go-qrdb (the datastore), or reaches each as a dedicated cluster over a remote transport through the same client, so key storage and the datastore can scale apart from the platform. The workload model and the Kubernetes entry paths are in [docs/kubernetes/architecture.md](docs/kubernetes/architecture.md).


## Features

Key capabilities include:

- **Certificate Authority** - Full X.509 PKI with ACME server/client, CRL management, and cross-signing
- **Key Management** - PKCS #8, PKCS #11, TPM 2.0 and Cloud KMS/HSM key storage (PKCS #8 and TPM 2.0 are always built in; `WITH_PKCS11`, `WITH_AWS_KMS`, `WITH_GCP_KMS`, `WITH_AZURE_KV` and `WITH_VAULT` in the [Makefile](Makefile) add the others)
- **TPM 2.0** - Hardware-backed security with attestation, sealing, and device identity
- **Web Services** - HTTP/1-3, TLS 1.3, REST API, WebAuthn/FIDO2, and OAuth2/OIDC/JWT authentication
- **SDN Controller** - OVS/OpenFlow with 802.1X certificate-based network access
- **DNS Server** - Authoritative DNS with auto-configured DNSSEC and DANE
- **Compute Orchestration** - QEMU/KVM VMs with automatic vTPM provisioning
- **Multi-Tenancy** - Per-tenant network isolation with VLAN enforcement
- **Secure Boot** - UEFI Secure Boot with custom key enrollment and binary signing

### Planned Capabilities

These are designed but not yet implemented. They are documented here so the design is discoverable, not because the code ships today:

- **P2P network (letstrust.net)** (design) - The platform's control plane on attested nodes run by many operators: the free tier of LetsTrust. The plan lives in [docs/p2p/](docs/p2p/README.md). There is no P2P code today.
- **Firmware Support** (roadmap) - AVR, Raspberry Pi, and Android with secure OTA updates. See [docs/firmware/](docs/firmware/) and [ROADMAP.md](ROADMAP.md); only the AVR attestation provider, `pkg/firmware/avr/attestation`, exists today.

For what is complete and what remains, see [ROADMAP.md](ROADMAP.md).

Feature documentation is in [docs/](docs/README.md).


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


## Use Cases

- Private / Public / Hybrid Cloud Service Providers
- OEM Device Manufacturing & Provisioning
- Automated Device Fleet Management
- DevOps Automation Platform
- Enterprise Network Management
- Mobile Device Management
- PKI-as-a-Service
- WebAuthN / FIDO2 Integration
- Single Sign-On & MFA
- Secure Key, Password & Secret Store
- Digital Rights Management


## Documentation

For detailed documentation on architecture and components, see:

- [Documentation Hub](docs/README.md) - Complete documentation index
- [Architecture](docs/architecture/) - System design and security model
- [Roadmap](ROADMAP.md) - Complete vs remaining to the release candidate


## Build

The included [Makefile](Makefile) provides automated builds on 64-bit x86 Debian based operating systems. Install Go first (the version is in [go.mod](go.mod)), then run these commands in the root of your clone of this repository:

    # Initialize the build environment
    make init

    # Build the static platform binaries into bin/
    make build

    # Build the installer ISO bin/trusted-platform.iso with the platformctl
    # that make build made
    make isos

    # Cut an internal alpha from main: signed, annotated vX.Y.Z-alpha and
    # sdk/go/vX.Y.Z-alpha tags (docs/sdk/engineering.md §1)
    make release-alpha VERSION=v0.2.0-alpha

#### Core Dependencies

* [Linux](https://www.debian.org/)
* [Make](https://www.gnu.org/software/make/)
* [Golang](https://go.dev/)
* [Trusted Platform Module](https://trustedcomputinggroup.org/resource/trusted-platform-module-tpm-summary/)
* [Docker](https://www.docker.com/get-started/)
* [Buildkit](https://docs.docker.com/build/buildkit/)

#### Optional dependencies:

* [SoftHSM](https://www.opendnssec.org/softhsm/)
* [NitroKey](https://www.nitrokey.com/products/nitrokeys)
* [YubiKey](https://www.yubico.com/)
* [YubiHSM](https://www.yubico.com/products/hardware-security-module/)
* Other PKCS #11 HSM

> For FIPS compliance, a FIPS certified token is required.

Supported Operating Systems:

* [Debian](https://www.debian.org/)
* [Alpine](https://www.alpinelinux.org/)
* more to come ...

## Install

The easiest way to install the Trusted Platform is to use the ISO installer or docker container, as they include the platform software with automation capabilities that facilitate the installation and configuration for custom secure boot key enrollment, binary signing, TPM 2.0, LUKS full disk encryption, and support tooling.

See the [Reference Architecture](docs/architecture/reference.md) for details on the various components and how they're configured.

#### Configuration

Copy a deployment profile (single-node, dedicated, high-availability) from [`configs/platform/templates/`](configs/platform/templates/README.md) to `./config.yaml` (where you will run the `platformd` binary). Edit the configuration file according to your environment and requirements.

For local web console work, [`configs/platform/standalone/web-test.example.yaml`](configs/platform/standalone/web-test.example.yaml) starts platformd on a swtpm socket (`/tmp/swtpm/swtpm.sock`) with in-memory quicbaas and REST on 8443. `make config` copies it to `pkg/config.yaml`.

#### Quick Start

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


## SDK Integration

Use the Go SDK to integrate platform services into your applications:

```go
import (
    platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

    // Each protocol is registered by importing its transport package
    _ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
)

// Connect via Unix socket for local IPC (run as the user of the daemon, root)
client, err := platform.NewClient(ctx,
    platform.WithUnixSocket("/run/platformd.sock"),
    platform.WithOnlyProtocol(platform.ProtocolUnix))
if err != nil {
    return err
}
defer client.Close()

// Or connect via REST, gRPC, QUIC or MCP: import that transport package and
// use its options, for example platform.WithGRPCAddr("localhost:10443")
// with platform.WithTLSConfig(tlsConfig)

// Interact with platform services
status, err := client.Daemon().GetStatus(ctx, &platformv1.GetStatusRequest{})
if err != nil {
    return err
}
```

For detailed SDK documentation, see [docs/sdk/](docs/sdk/architecture.md).


## Algorithm Safety

Selecting secure encryption and hash function algorithms, padding schemes, and cipher suites are critical to the final security posture of an application. Be sure to check out the [Safe Curves](https://safecurves.cr.yp.to/) website for the latest updates on EC algorithms.

For general guidance:
- **EdDSA Curve25519** provides the best security by modern standards
- **RSA (PSS)** with 4096-bit keys is recommended for TPM 2.0 (which doesn't support Curve25519)
- The [NitroKey 3](https://www.nitrokey.com/products/nitrokeys) provides RSA 4096-bit and EC keys including Curve25519

Note that many low cost HSMs don't offer RSA 4096-bit keys or Curve25519. Check your HSM documentation closely prior to purchase.


## Vulnerabilities

The following critical vulnerabilities have been discovered in TPM 2.0:

* [CVE-2023-1017](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-1017)
* [CVE-2023-1018](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-1018)

For a detailed description, see [this article](https://blog.quarkslab.com/vulnerabilities-in-the-tpm-20-reference-implementation-code.html).


## Sponsors

|  |  |
| ------- | ----- |
| <img src="https://www.nitrokey.com/sites/all/themes/nitrokey/logo.svg" width="64">| Thanks for 3 NitroKey HSM 2 devices to assist in PKCS #11 & Raft development! |


## Support

A [Discord server](https://discord.gg/TuJex32b) has been created for community support.

Please consider supporting this project for ongoing success and sustainability. I'm a passionate open source contributor making a professional living creating free, secure, scalable, robust, enterprise grade, distributed systems and cloud native solutions.

I'm also available for international consulting opportunities. Please let me know how I can assist you or your organization in achieving your desired security posture and technology goals.

https://github.com/sponsors/jeremyhahn

https://www.linkedin.com/in/jeremyhahn
