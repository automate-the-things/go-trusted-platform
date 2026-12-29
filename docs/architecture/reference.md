# Reference Architecture

> **Status: REFERENCE** · Last verified: 2026-12-27
> The IoT reference architecture and the "fully configured" system requirements.

There are many different ways to deploy and use the Trusted Platform, for example, home, office or corporate authentication and network access, devops automation workflows, building secure, trusted web services, and running a public or private cloud.

This page describes an Internet of Things (IoT) platform that operates as a hybrid cloud.

![IoT reference architecture](../assets/reference-architecture.drawio.png?raw=true "IoT Reference Architecture")

# System Requirements

A "fully configured" system in the reference architecture meets these requirements:

1. Hardware TPM 2.0
2. Secure Boot enabled
3. BIOS password set
4. Custom UEFI keys enrolled
5. Signed Linux EFI Stub
6. Shim removed
7. LUKS encrypted root file system
8. LUKS key sealed to TPM

Note that a software TPM (SWTPM) does not meet the requirements for a "fully configured" Trusted Platform instance. It does not give the protection of a hardware TPM.

# Unified Kernel Image & Immutable Infrastructure

The Trusted Platform is intended to run on [immutable infrastructure](https://www.hashicorp.com/en/resources/what-is-mutable-vs-immutable-infrastructure).

`platformctl iso create` builds an installation ISO. It downloads the Alpine Linux ISO (3.22.2 by default, `--alpine-version`), generates Secure Boot keys unless `--generate-keys=false` is set, and adds the platform software and configuration.

The kernel is the Alpine kernel, unless the ISO carries a FIPS kernel that you built with `build/docker/fips-kernel-builder`. During installation the installer uses `dracut` to build a [Unified Kernel Image](https://github.com/uapi-group/specifications/blob/main/specs/unified_kernel_image.md) (UKI) on the target. The UKI combines the kernel, the initramfs, the command line and an [EFI stub](https://docs.kernel.org/admin-guide/efi-stub.html). It is signed with the Secure Boot key, so the [UEFI firmware](../firmware/secure-boot.md) can start it directly once the keys are enrolled.

A new kernel needs a new UKI. When Secure Boot is enabled, the installer adds a hook that runs `platformctl install uki-rebuild` after a kernel package update. The command rebuilds and signs the UKI. You can also run it by hand, or install the node again from a new ISO.

The Trusted Platform supports bare metal, virtual, cloud, containerized and hybrid environments.
