# FIPS Mode — CLI

> **Status: NORMATIVE** · Scope: `--fips` flags and the FIPS `make` targets · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

FIPS mode has no command group of its own. It is a boolean `--fips` flag on the
commands that build or install a system, plus six `make` controls.

## 1. `make` controls

| Control | Effect |
|---|---|
| `WITH_FIPS=1` | Adds the `fips` build tag to every `make` build and test target, and exports `GOFIPS140=$(FIPS_MODULE)` to it. Default `0` |
| `FIPS_MODULE=<version>` | The Go Cryptographic Module a `WITH_FIPS=1` build links in. Default `v1.26.0` |
| `make -s print-fips-module` | Prints `FIPS_MODULE` |
| `make -s print-build-tags [WITH_FIPS=1]` | Prints the assembled tag list; use it for any `go` command that `make` does not wrap |
| `make test-fips` | Builds `./...`, then runs `make test`, both tagged `fips` under `GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only`. The unit-test output also goes to `FIPS_LOG` (default `go-trusted-platform-fips.log` in `$TMPDIR` or `/tmp`); when `make test` fails, the verdict is `scripts/foreignfailures -job fips`, which passes only if every failure is a listed panic of `$(FIPS_FOREIGN_BASELINE)` (`.github/foreign-failures-fips.tsv`) and the other tests of each panicked package pass when rerun by name ([the FIPS baseline](../test/integration.md#the-fips-baseline)). So the target's exit status is not simply that of `make test`. `SHARD=<n> SHARDS=<m>` runs one part of the package list |
| `make test-fips-touched BASE=<ref> TIP=<ref>` | Runs the unit tests of the Go packages changed between the two commits, and of their direct importers, with the same tags, environment and baseline verdict. Both variables are required. It runs nothing when the range touches no Go package or the whole module |

```sh
make build WITH_FIPS=1
go vet -tags "$(make -s print-build-tags WITH_FIPS=1)" ./pkg/...
make test-fips
make test-fips FIPS_MODULE=latest   # the module source of the installed Go release
make test-fips-touched BASE=origin/main TIP=HEAD
```

## 2. `--fips` flags

Each flag is a boolean, default `false`, never required.

| Command | Effect |
|---|---|
| `platformctl iso create --fips` | Builds a FIPS ISO: x86_64 only, FIPS kernel and OpenSSL provider, `fips=1`, `-fips` name suffix; the installer configuration on the ISO gets `os.fips: true`, and an installer without a configuration file runs with `--fips`. The stock kernel is not prefetched |
| `platformctl install system --fips` | Sets `os.fips` (overriding the config file only when given). LUKS uses `pbkdf2`, and the FIPS kernel and OpenSSL provider are installed |
| `platform-initrd boot --fips`, `platform-initrd recovery --fips` | Recorded in the initrd configuration but **not read**. The keyslot KDF follows the kernel's FIPS mode |
| `platformctl firstboot --fips` | Parsed but **not read** |

```sh
platformctl iso create --fips --output platform-fips.iso
platformctl install system --fips --disk /dev/sda
```

The `fips` and `production-hs` installer profiles set the same `os.fips` from a
profile instead of a flag.
