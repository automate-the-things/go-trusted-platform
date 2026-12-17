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
| `src/hooks/index.ts` | M +86/-0 | `web/src/hooks/index.ts` (console newer) | lacks, needed | barrel: re-exports the branch hooks; only the export lines of the needed hooks (`use-tenant-lifecycle`, `use-iam-tenants`, `use-sdn-bridge`) are needed, the rest go with their obsolete hooks |
| `src/hooks/use-attestation-collect.test.tsx` | A +82/-0 | none (absent) | obsolete | test of `src/hooks/use-attestation-collect.ts`, goes with it |
| `src/hooks/use-attestation-collect.ts` | A +108/-0 | none (absent) | obsolete | the console's `web/src/app/(dashboard)/attestation/collect/page.tsx` (#2038 rows) makes the same four calls itself |
| `src/hooks/use-bmc-users.test.tsx` | A +212/-0 | `web/src/hooks/use-bmc-users.test.tsx` (console newer) | equivalent | test of `src/hooks/use-bmc-users.ts`, goes with it |
| `src/hooks/use-bmc-users.ts` | A +251/-0 | `web/src/hooks/use-bmc-users.ts` (console newer) | equivalent | the console's copy (#2040) is newer; it keeps the connection account's password and slot (console `bmc-users-card.test.tsx`) |
| `src/hooks/use-bmc.test.tsx` | A +244/-0 | none (absent) | equivalent | test of `src/hooks/use-bmc.ts`, goes with it |
| `src/hooks/use-bmc.ts` | A +229/-0 | none (absent) | equivalent | BMC profile REST reads and power/boot actions; the console's `web/src/app/(dashboard)/devices/bmc/page.tsx` (#2039, #2040, #2430) covers them per profile |
| `src/hooks/use-container-ops.test.ts` | A +142/-0 | none (absent) | obsolete | test of `src/hooks/use-container-ops.ts`, goes with it |
| `src/hooks/use-container-ops.ts` | A +230/-0 | none (absent) | obsolete | the console's `web/src/app/(dashboard)/compute/containers/[id]/container-detail-client.tsx` (#2045) makes the same four calls |
| `src/hooks/use-device-lookup.ts` | A +122/-0 | none (absent) | equivalent | the console's `web/src/app/(dashboard)/devices/lookup/page.tsx` and `components/features/devices/device-profile-lookup.tsx` (#2049) make 10 of its 11 calls; the eleventh, getDeviceProfile, only re-reads a matched profile by ID (calls getDeviceProfile, which the console never calls) |
| `src/hooks/use-device-template-actions.ts` | A +38/-0 | none (absent) | obsolete | the console's `web/src/app/(dashboard)/devices/templates/` pages (#2047 rows, `[id]/create-profile`) make the same calls |
| `src/hooks/use-device-toggle.test.tsx` | A +151/-0 | `web/src/hooks/use-device-toggle.test.tsx` (console newer) | lacks, needed (test) | unit test of `src/hooks/use-device-toggle.ts`, which the console has byte-identical; console tests of it: `src/hooks/use-device-toggle.test.tsx` |
| `src/hooks/use-gateway-bgp.race.test.tsx` | A +96/-0 | none (absent) | equivalent | superseded-read race test of `use-gateway-bgp.ts`; the console's gateway page has its own tests; its race handling was not checked line by line |
| `src/hooks/use-gateway-bgp.test.ts` | A +44/-0 | none (absent) | equivalent | test of `use-gateway-bgp.ts`, goes with it |
| `src/hooks/use-gateway-bgp.ts` | A +269/-0 | none (absent) | equivalent | BGP peers, prefix announce/withdraw and IPAM allocations; the console's `web/src/app/(dashboard)/networking/gateway/page.tsx` (#2051, tested by `page.bgp-ipam.test.tsx`) |
| `src/hooks/use-iam-tenants.test.ts` | A +44/-0 | none (absent) | lacks, needed | test of `src/hooks/use-iam-tenants.ts`, goes with it |
| `src/hooks/use-iam-tenants.ts` | A +105/-0 | none (absent) | lacks, needed | IAM tenant edit (IAMService.UpdateTenant); the console's `web/src/app/(dashboard)/iam/tenants/page.tsx` lists, creates and deletes but never updates a tenant |
| `src/hooks/use-invitation-detail.ts` | A +85/-0 | none (absent) | equivalent | invitation get / get by token; the console's `components/features/invitation/invitation-summary.tsx` and `web/src/app/(dashboard)/tenant/invitations/page.tsx` (#2056) read the same |
| `src/hooks/use-invitation-lookup.test.ts` | A +119/-0 | none (absent) | equivalent | test of `src/hooks/use-invitation-lookup.ts`, goes with it |
| `src/hooks/use-invitation-lookup.ts` | A +188/-0 | none (absent) | equivalent | invite-token lookup for the accept page; the console's `invitation-summary.tsx` (#2056) reads by token |
| `src/hooks/use-kms-ops.test.ts` | A +88/-0 | none (absent) | obsolete | test of `src/hooks/use-kms-ops.ts`, goes with it |
| `src/hooks/use-kms-ops.ts` | A +214/-0 | none (absent) | obsolete | hash, HMAC, random, data keys, key import and backend status over REST; superseded by main's #2849 (`4e5a6ebbf4`, KMS Crypto tools page on the JS SDK), which landed after the console import and is NOT in the console: port #2849 instead |
| `src/hooks/use-logout.test.tsx` | A +116/-0 | none (absent) | lacks, needed (test) | unit test of `src/hooks/use-logout.ts`, which the console has byte-identical; console tests of it: none |
| `src/hooks/use-platform-daemon.ts` | A +109/-0 | none (absent) | obsolete | the console's `hooks/use-platform-services.ts` makes the same nine calls |
| `src/hooks/use-policy-tools.ts` | A +64/-0 | none (absent) | equivalent | policy validate and test; the console's `web/src/app/(dashboard)/iam/policies/[name]/policy-detail-client.tsx` and `policies/new/page.tsx` (#2551) |
| `src/hooks/use-reported-gateways.test.tsx` | A +178/-0 | none (absent) | obsolete | test of `src/hooks/use-reported-gateways.ts`, goes with it |
| `src/hooks/use-reported-gateways.ts` | M +32/-22 | `web/src/hooks/use-reported-gateways.ts` (console = merge base) | obsolete | no behaviour change: moves the read out of a synchronous setState in an effect (react-hooks lint refactor); the console's copy is the merge-base one |
| `src/hooks/use-sdn-bridge.ts` | A +54/-0 | none (absent) | lacks, needed | bridge read for the SDN bridge detail page (`networking/sdn/[bridge]`), which the console lacks |
| `src/hooks/use-signed-in-identity.test.tsx` | A +106/-0 | none (absent) | lacks, needed (test) | unit test of `src/hooks/use-signed-in-identity.ts`, which the console has byte-identical; console tests of it: none |
| `src/hooks/use-switch-ports.ts` | A +80/-0 | none (absent) | equivalent | the console's `hooks/use-switches.ts` and `web/src/app/(dashboard)/networking/switches/page.tsx` make the same five calls (list, status, enable, disable, VLAN) |
| `src/hooks/use-tenant-lifecycle.test.ts` | A +117/-0 | none (absent) | lacks, needed | test of `src/hooks/use-tenant-lifecycle.ts`, goes with it |
| `src/hooks/use-tenant-lifecycle.ts` | A +243/-0 | none (absent) | lacks, needed | tenant suspend/resume, DEK status and rotate, quota check, update and delete (TenantService); the console calls none of suspend, resume, DEK or quota check |
| `src/hooks/use-toast.test.tsx` | A +208/-0 | none (absent) | lacks, needed (test) | unit test of `src/hooks/use-toast.ts`, which the console has byte-identical; console tests of it: none |
| `src/hooks/use-vm-operations.test.ts` | A +95/-0 | none (absent) | obsolete | test of `src/hooks/use-vm-operations.ts`, goes with it |
| `src/hooks/use-vm-operations.ts` | A +133/-0 | none (absent) | obsolete | the console's `components/features/compute/vm-disks-card.tsx` and `hooks/use-vm-migration.ts` (#2044, #2045) make the same 13 calls |
| `src/hooks/use-vtpm-templates.ts` | A +198/-0 | none (absent) | obsolete | the console's `web/src/app/(dashboard)/devices/vtpm/templates/page.tsx` (#2071) and `vtpm/[id]/vtpm-detail-client.tsx` make the same 12 calls |

## Total

To be written when every directory is done.
