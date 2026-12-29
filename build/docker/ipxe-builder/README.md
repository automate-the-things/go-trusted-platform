# iPXE builder

Builds the EFI iPXE programs the PXE server serves — the arm64 one to a
Raspberry Pi after its U-Boot stage or to the QEMU virt stand-in, the x86-64
one to a UEFI PC — from one pinned upstream release with one set of
overrides, inside an Alpine container:

| Target | Served as | Used for |
|---|---|---|
| `bin-arm64-efi/snponly.efi` | `snponly-aarch64.efi` (DHCP client architecture `0x000b` / `0x0016`) | every network-booting AArch64 node |
| `bin-x86_64-efi/ipxe.efi` | `ipxe.efi` (`0x0007` / `0x0009`) | x86-64 UEFI nodes, once `make netboot-media` has signed it |

```
make build          # output/<target> + SHA256SUMS beside each, manifest.json
make verify         # check the binaries against their SHA256SUMS
```

or, from the repository root, `make ipxe-build`. The build is skipped when
`output/manifest.json` already carries the cache key of the current inputs
(the iPXE version and the pinned SHA-256 of its tarball, the targets,
`configs/nap.h`, the Dockerfile and the build script) and `make verify`
passes. A header you add to `configs/` is applied to the build, but it is
part of the cache key only when you also add it to `CONFIG_INPUTS` in the
Makefile.

## Why not upstream's arm64 binary

`boot.ipxe.org` serves the same `arm64-efi/snponly.efi`, and the PXE
server would fetch it — but it cannot run under U-Boot. iPXE's EFI nap
executes WFI whenever it waits (its banner prompt, DHCP, every download)
and relies on the firmware's timer interrupt to wake the CPU. U-Boot's EFI
implementation is polled: timer events fire inside boot-service calls and
never from an interrupt, so the WFI is never woken. The symptom is iPXE
printing `Press Ctrl-B for the iPXE command line...` and stopping, with the
vCPU idle at a `wfi` (measured over QMP on QEMU virt with U-Boot 2026.07
and iPXE 2.0.0, 2026-09-22; upstream tracks it as ipxe/ipxe discussion
#605). `configs/nap.h` selects `NAP_NULL`, which spins instead; every wait
then keeps calling boot services, which is what dispatches U-Boot's timers.
Nothing else differs from upstream's snponly build.

The PXE server serves this build through `ServerConfig.FirmwareOverrides`
(the `platformctl iso test pxe --ipxe` flag, and in the bootstrap container
`BOOTSTRAP_ARM64_IPXE`, which becomes `pxeboot --firmware-override`).
`make netboot-media` takes it from `output/` as well. It is
Authenticode-signed with the platform's db key on the way out, like every
EFI binary the server hands to a Secure Boot client.

## x86

Upstream's `ipxe.efi` runs on vendor UEFI, but nobody the platform's
firmware trusts has signed it, so an x86-64 node with Secure Boot on refuses
it. `make netboot-media` signs this build's `ipxe.efi` with the platform's db
key, the key that signs the kernels, and puts it in the build as
`firmware/ipxe.efi` (`x86_64_ipxe` in its index). The bootstrap container
gets it as `BOOTSTRAP_X86_64_IPXE` and serves it as `ipxe.efi`; upstream's is
then not downloaded. The node's firmware must have the platform's db
certificate enrolled.

The container's own compiler builds it, because Alpine packages no x86-64
cross compiler. On a host that is not x86-64 it is left out of the default
targets, and asking for it is an error. A netboot build without the file
says so in its log, and the container serves upstream's.

`ipxe32.efi` and `undionly.kpxe` stay upstream's.
