# Measured direct boot

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

How a confidential guest's firmware, kernel, initrd and command line come under the launch measurement, with nothing the host can write between them. Reference values come from the image build (`node-image-reference-values`).

## Acceptance

A confidential guest boots a signed unified kernel image by direct boot with no host-writable variable store: the firmware, the kernel, the initrd and the command line are covered by the launch measurement or by the firmware's measurements into the in-guest register; Secure Boot keys are built into the measured firmware; the root file system is read-only and verified against a root hash in the measured command line. The image build publishes the launch measurement as a reference value (`node-image-reference-values`), computed without the hardware. Acceptances: fixture (the launch digest computed from the build equals the digest in recorded evidence for that build); hardware (a guest whose command line or initrd was changed by the host is refused a key).
