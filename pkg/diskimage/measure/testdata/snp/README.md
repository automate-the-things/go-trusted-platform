# Test vectors of the SEV-SNP launch measurement

The digests come from an independent calculator, not from the code under test: [sev-snp-measure](https://github.com/virtee/sev-snp-measure) 0.0.12 (Apache-2.0), the release on PyPI, run once by hand. None of its code is in this repository.

| File | Content |
|---|---|
| `firmware.fd` | A made-up firmware file of 16 KiB: a byte pattern with SEV metadata and a footer table. It holds no code. `defaultTestFirmware` in `snp_test.go` builds it, and the test compares the two. SHA-256 `0d6ed3e4ad0a782acd9f5dfee917d9385d3183f7facf6f169792daf29d84bba6` |
| `image.efi` | A line of text in place of the guest image, because the measurement holds only the file's hash. SHA-256 `3644e0cb728ebc7195151e34b8e625863d6ffdef350847942eb049a117a6c4a8` |
| `vectors.json` | One entry for each run: the number of processors, the CPU model, the feature word (in decimal) and the digest the calculator printed |

The calculator was installed in a directory of its own outside the repository:

```sh
python3 -m venv "$DIR"
"$DIR/bin/pip" install sev-snp-measure==0.0.12
```

Each digest is the output of one run in this directory, with the three values of its entry:

```sh
"$DIR/bin/sev-snp-measure" --mode snp --vmm-type QEMU \
  --vcpus <processors> --vcpu-type <cpu_model> --guest-features <features, in hexadecimal> \
  --ovmf firmware.fd --kernel image.efi
```

No `--initrd` and no `--append` is given: the guest gets neither, and the calculator puts the hashes of the empty ones into the page.

A CPU model joins `snpProcessorSignatures` together with a vector here; `TestPredictSNPLaunch_KnownVectors` fails for a model without one.
