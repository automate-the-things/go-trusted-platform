# Device firmware inventory

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Firmware of devices that do not measure themselves, shown as reported, not as measured.

## Acceptance

Record the firmware revisions of the baseboard controller, network adapters, drives and accelerators in the node's launch register at boot and on change, so they appear in the manifest as reported by measured code; a device that cannot be read is listed as such. Acceptance: on a node with a TPM, a changed device firmware revision adds an entry to the launch register and appears in the next manifest head, and an unreadable device is listed as unreadable.
