# Firmware Trust

> **Status: REFERENCE** · Scope: index of this folder · Last verified: 2026-12-23

This feature makes UEFI firmware refuse a boot image the platform did not sign,
and proves the image is bootable before it writes a key. It covers Secure Boot
keys and enrollment, Unified Kernel Images, Authenticode signing and kernel
module signing.

| Page | Content |
|---|---|
| [user.md](user.md) | Tasks: check a node, enroll keys, build and sign an image, recover a node |
| [cli.md](cli.md) | Every verb and flag |
| [api.md](api.md) | What each of the six transports carries |
| [architecture.md](architecture.md) | The trust model, component boundaries, failure posture |
| [engineering.md](engineering.md) | Exported surface, invariants, errors, tests |
| [secure-boot.md](secure-boot.md) | The `secure-boot:` configuration, kernel module signing, the hardware tests |
| [avr-attestation.md](avr-attestation.md) | The AVR attestation provider |
| [rpi.md](rpi.md) | The Raspberry Pi boot chain: what is built and what is not |
| [android.md](android.md) | Android: a design, not implemented |

There is no `platformctl firmware` or `platformctl ota` command and no
`firmware:` configuration section.
