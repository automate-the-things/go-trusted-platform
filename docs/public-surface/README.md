# Public surfaces

> **Status: NORMATIVE** · Scope: the public surfaces listed in `surfaces.yaml`, their guards and the change rule · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

SPEC row `public-surface-stability`.

A public surface is anything a party outside one platform release depends on: a program built against the SDK, a script calling `platformctl`, a file an older release wrote and a newer one reads. [surfaces.yaml](surfaces.yaml) lists each one with its version, its level and the guard that fails the build on an incompatible change.

## The rule

- **Until the version 1 release-candidate freeze** (`frozen: false`), any surface may change with no compatibility or migration code. Each change is still visible: its guard fails until the golden file or fixture is updated in the same change, and the diff of that file is what the reviewer reads.
- **From the freeze** (`frozen: true`, set with the version 1 release candidate), within a major version:
  - no surface is removed and none changes incompatibly; change is additive only;
  - a deprecated name keeps working until the next major version and through at least two minor releases after the one that deprecates it, and the release notes name its replacement;
  - an upgrade from the previous release is tested in CI;
  - a guard on a `stable` surface fails the build on an incompatible change even when its golden file was updated, because it also compares with the golden file of the last release.

What is built today: `frozen` is `false`. Only the Go SDK's guard (`sdk-api-diff`) reads `frozen` and has the comparison with the last release. The other guards compare with their own golden file or fixture only. The guard of the gRPC API (`proto-breaking`) is `planned`, so nothing in the list fails the build on a breaking `.proto` change yet. CI has no upgrade test from the previous release yet.

## Levels

- `stable`: the rule above applies. A guard on a `stable` surface fails the build.
- `preview`: built, tested and shipped, and free to change in a minor release; the change is stated in the release notes. A guard on a `preview` surface reports the change and prints the text for the release notes; it never fails the build.

Every surface in the list today is `stable`. The platform's extension contracts are not built and not listed yet: the extension points (console panels, network functions, compute drivers, node-image recipes) and the plugin command table in `platformctl`. Each is `stable` at version 1; no contract ships at level `preview`.

## The list

Each entry under `surfaces:` has:

| Key | Meaning |
|-----|---------|
| `name` | The surface's name, unique in the list. |
| `description` | What the surface is, in one sentence. |
| `version` | Its version. `release` means it is versioned with the platform release itself (`platformctl`'s commands and output). |
| `version_source` | Where the code states the version, so the list cannot drift from it: `const:<dir>.<Name>` (a constant), `module:<dir>` (the major of the module's release in the `VERSION` file; the repository's go.mod must require that same release, and the module path must allow the major) or `proto-package:<dir>` (the version suffix every `.proto` package in the directory shares). Required unless `version` is `release`; with `release` it must be absent. |
| `level` | `preview` or `stable`. |
| `owner` | The directory that owns the surface. |
| `guard` | The `id` of the guard under `guards:`. |

Each entry under `guards:` has an `id` and a `status`:

- `built`: `test` names the guard test as `<dir>.<TestName>`, and that test's doc comment carries the line `Public surface guard: <id>.` The test must be one `go test` runs: named `Test` or `Test` followed by a character that is not a lower-case letter, with one `*testing.T` parameter and no result. CI must also run it: its file builds there, `TEST_SKIP` does not match it, and its package is under `pkg/`, `cmd/`, `internal/` or `sdk/go/`. A package that `TEST_EXCLUDE` (`make test`) or `RACE_EXCLUDE` (`make test-race`) matches counts only when `TEST_UNIT_PKGS` names it.
- `planned`: `plan` names the plan slice or row that builds it.

Each entry under `internal:` names a format version constant (`<dir>.<Name>`) whose writer and reader always ship in one release, with the `reason`.

## What fails the build

`pkg/arch/publicsurface_test.go`:

- `TestPublicSurface_EveryEntryHasVersionLevelGuard`: a list with no `frozen:` key; a surface or guard listed twice; an entry with no description, no version, an unknown level, no owner directory, no guard, or a guard not under `guards:`; a version that differs from its `version_source`; a guard no surface uses; an internal entry that names no constant or gives no reason.
- `TestPublicSurface_EveryGuardIsListed`: a test carrying a guard line whose id is not listed, is listed as `planned`, or is listed with another test; a guard listed as `built` that no test carries; a guard line outside a test function's doc comment, or on a function `go test` does not run; a guard test CI does not run.
- `TestPublicSurface_VersionedFormatsAreListed`: a format version constant in `pkg/` or `sdk/go/` (a package-level constant whose name has a format word, such as manifest, envelope, store, config, record, seed, image or layer, before `Version`) that is neither a surface's `version_source` nor an internal entry, or whose value the scan cannot resolve (it resolves a literal, a conversion of one and the name of another constant of the package; iota or an expression is refused). A new stored or exchanged format cannot be added unseen.

## The public names

The files `pkg/arch/testdata/names/<kind>/<owner>.golden` list the names a user of a release writes down elsewhere: configuration keys, permission names, error codes, audit record names and metric names. Each line is a name and what depends on it: a setting's type, an operation's permission, an error's domain, an audit record's resource and event type, or a metric's type and labels. The test `TestPublicNames_MatchTheFile` of the package that owns the names compares the file with the code and names each one that was removed, changed or added; `pkg/arch/publicnames_test.go` fails when a kind has no file, a file no such test, or a test no file. `make update-public-surface` rewrites the files.

A setting is listed under the key its decoder accepts: `[]` stands for the elements of a list and `<key>` for a name the operator chooses. Its default is shown when the program sets one before it reads the file; a value the code fills in later is not. A default that depends on the machine or the build is written as such, and a secret setting's default never appears. A removed name or a changed type breaks its users. An added name does not, and neither does a changed default, which is listed and goes in the release notes.

## Accepting a change

1. Run the failing guard and read what it reports: each line names what was added, removed or changed.
2. Before the freeze, update the golden file or fixture in the same change; `make update-public-surface` rewrites the Go SDK's and the files of the public names, and the command that a failing `platformctl` guard prints rewrites the command and JSON golden files. The route golden files are edited by hand. A removal needs a sentence in the PR saying who used it and why they no longer do.
3. After the freeze, a removal or incompatible change of a `stable` surface waits for the next major version. Deprecate it instead and state the period in the release notes.
4. A `preview` change goes in the release notes, with the text the guard prints.

## Adding a surface

A row that adds a public surface adds its entry here, with its guard, in the same PR. The surfaces still to come and the rows that add them:

- the platform infrastructure-as-code contract: row `platform-iac-contract`;
- the node-image and seed formats: the rows that build them;
- the conformance suite a hosting provider runs against its node: row `public-surface-stability`;
- the extension contracts: rows `platform-extension-points` and `plugin-commands`.

The capability and usage record formats ([docs/p2p/contract.md](../p2p/contract.md)) are not added by a row of this repository: letstrust.net's SPEC carries the rows `attested-capability-records` and `signed-usage-records`.
