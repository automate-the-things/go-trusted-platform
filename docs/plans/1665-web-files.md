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

## Total

To be written when every directory is done.
