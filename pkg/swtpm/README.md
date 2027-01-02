# pkg/swtpm

Runs a software TPM: one `swtpm` process per TPM, for a QEMU VM
(`Config.QEMUMode` true) or for a TPM client such as go-tpm (false). The host
needs the `swtpm` and `swtpm_setup` programs.

- [swtpm process wrapper](../../docs/vtpm/engineering.md#swtpm-process-wrapper):
  modes, defaults and what each method does
- [swtpm integration](../../docs/compute/engineering.md#swtpm-integration):
  socket path limits, file permissions and use with QEMU

Run the unit tests with `make test-pkg PKG=./pkg/swtpm/`. They need no real
`swtpm`; the tests in `test/integration/vtpm/` do.
