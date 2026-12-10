# Confidential device model

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The fixed device set a confidential guest is launched with, the options the launcher refuses, and what the host can still do.

## Acceptance

A confidential guest is launched with a fixed, minimal device model and the launcher refuses, with a typed error naming it, each of: a host entropy device, a serial console, a guest agent channel, memory ballooning, memory or processor hot-plug, device pass-through without device attestation, a host-shared file system, suspend, memory snapshot and migration. The guest kernel is built with only the drivers of that model and takes entropy from the processor. Logs leave the guest only over an attested channel. The trust-boundary statement lists what remains: the host can deny service, observe I/O sizes and timing, and feed hostile input to the remaining drivers. Acceptance: a conformance test launches the class with each refused option in turn and gets the typed error; the guest's device list equals the model.
