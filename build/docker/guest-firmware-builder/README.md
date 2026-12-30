# Guest firmware builder

Builds the UEFI firmware a confidential guest starts with (row
`measured-direct-boot`), from pinned edk2 sources and the platform description
in `platform/`. The firmware starts one thing: a signed unified kernel image
whose SHA-256 is in the launch measurement. Without one it stops.

```
make build            # output/{GUEST_SEV.fd,SHA256SUMS,manifest.json}
make rebuild          # build even when the output is current
make verify           # check the output against SHA256SUMS
make cache-key        # the digest over every build input
```

or, from the repository root, `make guest-firmware-build`. `make build` does
nothing when `manifest.json` carries the cache key of the current inputs and
the file matches `SHA256SUMS`. `pkg/diskimage/guestfirmware` is the Go consumer:
it computes the same cache key, checks the output on the way back, and writes
the Secure Boot keys into the file (`WithKeys`). The file built here has no
keys, and firmware without keys checks no signature: never start a guest with
it.

The sources are edk2-stable202511 and the two submodules this platform compiles,
OpenSSL and Brotli. Each archive is checked against its pinned SHA-256 before it
is unpacked. No source is patched. The same inputs give the same file at any
time; `make guest-firmware-compare` builds it twice and compares. That holds for one builder
image and one build path (`/build/work`, which the container always uses):
another compiler package or another path gives another file, with another launch
measurement. A release uses one file, the one its values were computed from.

## Why no upstream build serves

edk2 has the two checks in two platforms and in none together:

- `OvmfPkg/AmdSev` compares the image with the hashes QEMU puts in the launch
  measurement. It has no Secure Boot, and it carries a boot loader for the case
  that no image is given.
- `OvmfPkg/OvmfPkgX64` has Secure Boot. It links a hash verifier that checks
  nothing.

`GuestSev.dsc` and `GuestSev.fdf` start from `AmdSev` and differ in this:

| Part | Here |
|---|---|
| Secure Boot | in: the image verification library, authenticated variables, and `PcdSecureBootSupported`, so the variable store starts from the copy inside this file |
| Boot loader, shell, setup screen, boot menu, recovery | out |
| Drivers for disks, USB, video, keyboards, FAT, UDF, virtio and network | out: the image comes over QEMU's configuration channel |
| Driver code of PCI devices (option ROMs) | never run |
| EBC interpreter, SMBIOS, boot logo, driver health | out |
| Firmware update | the service the core requires is there and takes no update |
| Virtual TPM | out: row `in-guest-vtpm` adds one |
| Random numbers | from the CPU's instruction only |
| Build type | `DEBUG`: a failed assertion stops the machine. A release build compiles the assertions out |

The debug messages go to I/O port 0x402, which the host can read. They name
drivers and digests and hold no secret.

## Why the platform has its own image loader

`platform/UkiLoadImageLib` replaces edk2's `QemuLoadImageLib`, for three
reasons:

- edk2's library first starts a boot loader the host passes under the name
  `etc/boot/shim`. The hash verifier compares three names only (kernel, initrd
  and command line) and reports success for every other one. A host could start
  any image signed with the owner's key, an old release for example, under the
  launch measurement of another image. Our library starts `kernel` and nothing
  else.
- When an image fails the signature check, edk2's x86 library falls back to the
  old Linux boot protocol, which checks no signature.
- When edk2's library returns, the boot manager goes on to the default boot file
  of every file system, and the configuration channel is one. Ours never
  returns: it prints `Guest firmware: stopped, no verified image: <reason>` on
  the console and halts.

It passes the image no options: the command line is the one inside the image.

## What the firmware takes from the host

QEMU's configuration channel (`fw_cfg`) is read before the guest has any other
input. The launch measurement covers the hash table and nothing else of it.

| Read | What it sets | What the firmware does with a bad one |
|---|---|---|
| Kernel, initrd, command line | the image | compares each with the measured hash table, and the kernel with the keys as well; refuses a difference |
| Any other named file for the boot file system (`etc/boot/*`) | nothing: the loader opens `kernel` only | reads it into memory and never starts it |
| ACPI tables (`etc/table-loader` and the files it names) | the devices, the interrupts, the processors, and code (AML) the guest kernel interprets | installs them unchecked |
| Memory map (`etc/e820`, `etc/memmap`, the memory size, `etc/reserved-memory-end`, `opt/ovmf/X-PciMmio64Mb`, `opt/org.tianocore/PagingLevel`) | which addresses are memory and which are devices | accepts the memory page by page; the processor refuses a page the host has not assigned to this guest, or swaps later |
| Processor count, and the hot-plug registers beside it | how many processors the firmware waits for | a wrong count stops or slows the start. The first state of each processor QEMU starts is measured |
| PCI description (`etc/extra-pci-roots`, `etc/hardware-info`) | the buses to search | no driver code of a device is run, and only the bus drivers are in the file |
| Boot order and menu (`bootorder`, `etc/boot-menu-wait`) | nothing: the one image is started first | not used for the choice of image |
| `etc/msr_feature_control`, `etc/system-states` | a processor setting, and whether suspend to memory is offered | taken as given |
| `opt/ovmf/PcdSetNxForStack` | whether the firmware's stack is executable | taken as given |

The ACPI tables are the serious one. AML can name any memory address, and the
guest kernel runs it. What that means for the guest, and what is still open, is
channel C17 of
[confidential-node/threat-model.md](../../../docs/confidential-node/threat-model.md).

## Limits

- **A hash that the table leaves out.** The verifier refuses an image whose hash
  differs, and accepts one the table has no entry for. The table is part of the
  launch measurement and QEMU always writes all three entries, so a table with
  one missing has another measurement.
- **A firmware without keys** checks no signature. `WithKeys` refuses a set with
  a key left out.
