# pkg/qemu

Builds the QEMU command line for a virtual machine and runs the process: UEFI
and U-Boot firmware, disks, swtpm, networking, Secure Boot key enrollment and
VFIO devices. `pkg/compute` uses it for local VMs.

- [QEMU package](../../docs/compute/engineering.md#qemu-package):
  architecture profiles, KVM, UEFI variables, Secure Boot keys and the test
  harness in `pkg/qemu/harness`
- [swtpm integration](../../docs/compute/engineering.md#swtpm-integration):
  how a VM gets its TPM

Run the unit tests with `make test-pkg PKG=./pkg/qemu/`. They need neither QEMU
nor `qemu-img`.
