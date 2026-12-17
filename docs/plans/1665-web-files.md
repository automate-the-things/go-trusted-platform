# Row #1665 branch: the web/ files trusted-platform-console lacks

Read-only inventory of the `web/` paths on `row/1665-ui-attestation` (tip
`9edd5705f8`, the "row #1665 blocked here: web/ is gone from main" wip
commit) against `trusted-platform-console` `main` at `0f544a73df`
(2026-12-15). Issue #3358, SPEC row: web. The Go part is in
`docs/plans/1665-go-changes.md` (#3353): main has all of it. Nothing is
deleted and no code changes with this inventory.

## Method

- Merge base of the branch and `origin/main`: `70d103dfe1` (2026-11-17).
  The branch is 130 commits past it.
- Scope: every path that
  `git diff --name-only 70d103dfe1 origin/row/1665-ui-attestation -- web/`
  prints: 302 paths, 243 added and 59 modified. None is deleted or
  renamed on the branch.
- Path map: the console was imported from go-trusted-platform at
  `e3db832c01` (13 Dec, commit `8ae3ddb214`) with `web/`,
  `test/integration/web/` and `cmd/platformctl/frontend/` at the same
  paths. So branch `web/<x>` is compared with console `web/<x>`. A path
  the console does not hold at that name is searched for by file name
  across the console tree (a move or rename) and by main's history (a
  delete or rename after the merge base).
- Checks run on each path, in order:
  1. Blob hash of the branch file against the console file at the same
     path. No path is byte-identical.
  2. When the console file equals the merge-base file, the console never
     took the branch's change.
  3. `git apply --check` of the branch's net per-file diff
     (merge base to branch) on the console file, forward and reverse.
     Reverse applying means the console already holds the change;
     forward applying means it does not and the change still fits.
  4. Otherwise the branch file and the console file were read side by
     side (diff of branch to console) and the console's newer code was
     checked for the branch's behaviour.
- Verdicts:
  - **identical**: the console file is byte-identical.
  - **equivalent**: the console has the same behaviour in newer code.
  - **lacks, needed**: the console lacks it and needs it today (what it
    does and why).
  - **obsolete**: superseded or dropped (by what).

## Files

| Branch path (`web/…`) | Status | Console path | Verdict | Note |
|---|---|---|---|---|
| `src/utils/cookie.test.ts` | A +159/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/cookie.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/dns-record-type.test.ts` | A +60/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/dns-record-type.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/dynamic-route.test.ts` | A +97/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/dynamic-route.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/eab-expiry.test.ts` | A +24/-0 | none (absent) | obsolete | test of `src/utils/eab-expiry.ts`, goes with it |
| `src/utils/eab-expiry.ts` | A +19/-0 | none (absent) | obsolete | used only by the branch's EAB detail page; the console's EAB page (`ca/eab/page.tsx`, #2050) shows the credential and its expiry in the list |
| `src/utils/eab-status.test.ts` | A +24/-0 | none (absent) | obsolete | test of `src/utils/eab-status.ts`, goes with it |
| `src/utils/eab-status.ts` | A +11/-0 | none (absent) | obsolete | used only by the branch's EAB detail page, superseded like `eab-expiry.ts` |
| `src/utils/errors.test.ts` | A +40/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/errors.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/getBaseUrl.test.ts` | A +67/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/getBaseUrl.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/jwt.test.ts` | A +155/-0 | none (absent) | lacks, needed (test) | unit test of `src/utils/jwt.ts`, which the console has byte-identical; console tests of it: none |
| `src/utils/pem-base64.test.ts` | A +29/-0 | none (absent) | lacks, needed | test of `src/utils/pem-base64.ts`, goes with it |
| `src/utils/pem-base64.ts` | A +34/-0 | none (absent) | lacks, needed | PEM to base64 DER for the CA sign page (`ca/sign`, CAService.SignCSR); the console has no CSR signing page |
| `src/lib/compute-state.test.ts` | M +6/-0 | `web/src/lib/compute-state.test.ts` (console = merge base) | lacks, needed | test of `src/lib/compute-state.ts`, goes with it |
| `src/lib/compute-state.ts` | M +2/-0 | `web/src/lib/compute-state.ts` (console = merge base) | lacks, needed | maps the daemon's VM_STATE_PAUSED to `suspended` (#1727); the console's copy is the merge-base one and shows a paused VM with the wrong status |
| `src/lib/device-profile-networks.test.ts` | A +132/-0 | none (absent) | lacks, needed (test) | unit test of `src/lib/device-profile-networks.ts`, which the console has byte-identical; console tests of it: none |
| `src/lib/device-status.test.ts` | A +70/-0 | none (absent) | lacks, needed (test) | unit test of `src/lib/device-status.ts`, which the console has byte-identical; console tests of it: none |
| `src/lib/pcr-baseline.test.ts` | A +85/-0 | none (absent) | lacks, needed | test of `src/lib/pcr-baseline.ts`, goes with it |
| `src/lib/pcr-baseline.ts` | M +3/-1 | `web/src/lib/pcr-baseline.ts` (console = merge base) | lacks, needed | label lookup checks own keys only, so a source named like an Object prototype key (`constructor`) prints as itself; the console's copy is the merge-base one |
| `src/lib/utils.test.ts` | A +41/-0 | none (absent) | lacks, needed (test) | unit test of `src/lib/utils.ts`, which the console has byte-identical; console tests of it: none |
| `src/lib/vm-detail.test.ts` | A +120/-0 | none (absent) | obsolete | test of `src/lib/vm-detail.ts`, goes with it |
| `src/lib/vm-detail.ts` | A +74/-0 | none (absent) | obsolete | helpers of the branch's VM detail page; the console's `compute/vms/[id]/vm-detail-client.tsx` (#2045, #2044 rows) is newer and holds its own |

## Total

To be written when every directory is done.
