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
| `src/components/features/attestation/device-report-card.tsx` | M +11/-8 | `web/src/components/features/attestation/device-report-card.tsx` (console = merge base) | obsolete | no behaviour change: moves state out of a synchronous setState in an effect (react-hooks lint refactor); the console's copy is the merge-base one and passes its own lint |
| `src/components/features/ca/cert-chain.test.tsx` | A +104/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/ca/cert-chain.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/ca/cert-detail.test.tsx` | A +117/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/ca/cert-detail.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/ca/cert-table.test.tsx` | A +184/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/ca/cert-table.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/ca/csr-viewer.test.tsx` | A +84/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/ca/csr-viewer.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/ca/issue-cert-form.test.tsx` | A +165/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/ca/issue-cert-form.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/compute/container-form.test.tsx` | A +198/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/compute/container-form.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/compute/container-table.test.tsx` | A +180/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/compute/container-table.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/compute/container-table.tsx` | M +3/-1 | `web/src/components/features/compute/container-table.tsx` (console newer) | obsolete | line wrapping only |
| `src/components/features/compute/vm-form.test.tsx` | A +188/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/compute/vm-form.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/compute/vm-metrics.test.tsx` | A +82/-0 | `web/src/components/features/compute/vm-metrics.test.tsx` (console newer) | obsolete | written against the merge-base `src/components/features/compute/vm-metrics.tsx`; the console's copy is newer (row PRs); console tests: `vm-metrics.test.tsx` |
| `src/components/features/compute/vm-table.test.tsx` | A +165/-0 | `web/src/components/features/compute/vm-table.test.tsx` (console newer) | obsolete | written against the merge-base `src/components/features/compute/vm-table.tsx`; the console's copy is newer (row PRs); console tests: `vm-table.test.tsx` |
| `src/components/features/devices/idevid-form.test.tsx` | A +230/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/devices/idevid-form.tsx`; the console's copy is newer (row PRs); console tests: `idevid-form.capability-gate.test.tsx` |
| `src/components/features/devices/idevid-form.tsx` | M +10/-2 | `web/src/components/features/devices/idevid-form.tsx` (console newer) | lacks, needed | treats an SDK refusal (`success: false`, `error` set) on the device list and on GenerateIDevID as a failure; the console's newer copy still reports it as success (the branch diff applies to it) |
| `src/components/features/devices/idevid-table.test.tsx` | A +237/-0 | none (absent) | lacks, needed | test of `src/components/features/devices/idevid-table.tsx`, goes with it |
| `src/components/features/devices/idevid-table.tsx` | M +6/-2 | `web/src/components/features/devices/idevid-table.tsx` (console = merge base) | lacks, needed | catches the renew/revoke rejection after onError has shown it (no unhandled promise rejection); console copy is the merge-base one |
| `src/components/features/devices/vtpm-form.test.tsx` | A +109/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/devices/vtpm-form.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/devices/vtpm-form.tsx` | M +1/-1 | `web/src/components/features/devices/vtpm-form.tsx` (console newer) | obsolete | toast text expression only (`error.message ||`), same output |
| `src/components/features/devices/vtpm-table.test.tsx` | A +169/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/devices/vtpm-table.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/devices/vtpm-table.tsx` | M +3/-1 | `web/src/components/features/devices/vtpm-table.tsx` (console newer) | lacks, needed | catches the delete rejection after onError has shown it (no unhandled promise rejection); the branch diff applies to the console's copy |
| `src/components/features/iam/permission-check-card.test.tsx` | A +119/-0 | none (absent) | equivalent | test of `permission-check-card.tsx`, goes with it |
| `src/components/features/iam/permission-check-card.tsx` | A +113/-0 | none (absent) | equivalent | permission check (IAMService.CheckPermission); the console's `app/(dashboard)/iam/permissions/page.tsx` (#2053) checks a permission itself |
| `src/components/features/iam/permission-tree.test.tsx` | A +143/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/iam/permission-tree.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/iam/role-picker.test.tsx` | A +141/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/iam/role-picker.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/iam/token-display.test.tsx` | A +104/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/iam/token-display.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/iam/token-form.test.tsx` | A +204/-0 | none (absent) | lacks, needed | test of `src/components/features/iam/token-form.tsx`, goes with it |
| `src/components/features/iam/token-form.tsx` | M +15/-4 | `web/src/components/features/iam/token-form.tsx` (console = merge base) | lacks, needed | a click on a scope's checkbox toggled the scope twice (no change); also resets the form on open without an effect; console copy is the merge-base one |
| `src/components/features/iam/user-form.test.tsx` | A +230/-0 | none (absent) | lacks, needed | test of `src/components/features/iam/user-form.tsx`, goes with it |
| `src/components/features/iam/user-form.tsx` | M +7/-3 | `web/src/components/features/iam/user-form.tsx` (console = merge base) | lacks, needed | the 8-character password minimum also applies when editing a user; console copy is the merge-base one |
| `src/components/features/iam/user-table.test.tsx` | A +175/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/iam/user-table.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/networking/dns-record-form.test.tsx` | A +376/-0 | none (absent) | obsolete | written against the merge-base `src/components/features/networking/dns-record-form.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/features/networking/dns-record-table.test.tsx` | A +184/-0 | `web/src/components/features/networking/dns-record-table.test.tsx` (console newer) | obsolete | written against the merge-base `src/components/features/networking/dns-record-table.tsx`; the console's copy is newer (row PRs); console tests: `dns-record-table.test.tsx` |
| `src/components/features/networking/dns-zone-table.test.tsx` | A +166/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/networking/dns-zone-table.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/networking/gateway-routes-table.test.tsx` | A +216/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/features/networking/gateway-routes-table.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/features/networking/sdn-topology.test.tsx` | A +88/-0 | none (absent) | lacks, needed | test of `src/components/features/networking/sdn-topology.tsx`, goes with it |
| `src/components/features/networking/sdn-topology.tsx` | M +2/-2 | `web/src/components/features/networking/sdn-topology.tsx` (console = merge base) | lacks, needed | a link with bandwidth 0 rendered a stray `0`; console copy is the merge-base one |
| `src/components/features/tpm/confirm-action.tsx` | A +64/-0 | none (absent) | lacks, needed | confirm dialog used by the admin tenants pages (`app/admin/tenants/confirm-dialog.tsx`), which the console lacks; its other user, `tpm/idevid`, is obsolete |
| `src/components/layout/app-sidebar.routes.test.ts` | A +73/-0 | none (absent) | obsolete | written against the merge-base `src/components/layout/app-sidebar.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/layout/app-sidebar.test.tsx` | A +194/-0 | none (absent) | obsolete | written against the merge-base `src/components/layout/app-sidebar.tsx`; the console's copy is newer (row PRs), with no test of the same name |
| `src/components/layout/app-sidebar.tsx` | M +15/-14 | `web/src/components/layout/app-sidebar.tsx` (console newer) | lacks, needed | sidebar links to the branch's new pages; only the links to the pages the console needs (tenant lifecycle, admin tenants, CA sign and verify, SDN bridge and switch detail) are needed |
| `src/components/layout/breadcrumbs.test.tsx` | A +102/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/layout/breadcrumbs.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/layout/header.test.tsx` | A +149/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/layout/header.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/layout/page-header.test.tsx` | A +90/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/layout/page-header.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/security/add-factor-wizard.test.tsx` | A +43/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/security/add-factor-wizard.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/security/factor-list.test.tsx` | A +170/-0 | `web/src/components/security/factor-list.test.tsx` (console newer) | obsolete | written against the merge-base `src/components/security/factor-list.tsx`; the console's copy is newer (row PRs); console tests: `factor-list.test.tsx` |
| `src/components/security/vendor-badge.test.tsx` | A +106/-0 | none (absent) | lacks, needed (test) | unit test of `src/components/security/vendor-badge.tsx`, which the console has byte-identical; console tests of it: none |
| `src/components/theme-toggle.tsx` | M +3/-6 | `web/src/components/theme-toggle.tsx` (console = merge base) | obsolete | no behaviour change: moves state out of a synchronous setState in an effect (react-hooks lint refactor); the console's copy is the merge-base one and passes its own lint |
| `src/components/ui/data-table.test.tsx` | A +263/-0 | none (absent) | obsolete | written against the merge-base `src/components/ui/data-table.tsx`; the console's copy is newer (row PRs); console tests: `data-table.select.test.tsx` |
| `src/components/ui/sidebar.tsx` | M +28/-11 | `web/src/components/ui/sidebar.tsx` (console = merge base) | obsolete | no behaviour change: moves state out of a synchronous setState in an effect (react-hooks lint refactor); the console's copy is the merge-base one and passes its own lint; it also adds a `data-active` attribute only the branch's sidebar tests read |
| `src/app/(auth)/invite/[token]/invite-accept-client.test.tsx` | A +88/-0 | none (absent) | equivalent | test of `src/app/(auth)/invite/[token]/invite-accept-client.tsx`, goes with it |
| `src/app/(auth)/invite/[token]/invite-accept-client.tsx` | A +125/-0 | none (absent) | equivalent | invite link landing: shows the invitation and accepts it; the console accepts by token on `app/auth/webauthn/page.tsx` with `components/features/invitation/invitation-summary.tsx` (#2056, InvitationByToken + AcceptInvitation) |
| `src/app/(auth)/invite/[token]/page.tsx` | A +9/-0 | none (absent) | equivalent | route wrapper of `invite-accept-client.tsx`, goes with it |
| `src/app/admin/invitations/detail/page.tsx` | A +61/-0 | none (absent) | obsolete | read-only view of one invitation (InvitationService.Invitation); the console reads invitations in `app/admin/invitations/page.tsx` and `(dashboard)/tenant/invitations/page.tsx` (#2056) |
| `src/app/admin/invitations/page.test.tsx` | A +49/-0 | `web/src/app/admin/invitations/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/admin/invitations/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/admin/invitations/page.tsx` | M +75/-43 | `web/src/app/admin/invitations/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/admin/tenant/page.test.tsx` | A +164/-0 | none (absent) | obsolete | test of `src/app/admin/tenant/page.tsx`, goes with it |
| `src/app/admin/tenant/page.tsx` | M +57/-45 | `web/src/app/admin/tenant/page.tsx` (console = merge base) | obsolete | no behaviour change: moves the tenant read out of a synchronous setState in an effect (lint refactor); console copy is the merge-base one |
| `src/app/admin/tenants/[id]/page.tsx` | A +9/-0 | none (absent) | lacks, needed | route wrapper of `tenant-detail-client.tsx` |
| `src/app/admin/tenants/[id]/tenant-detail-client.test.tsx` | A +301/-0 | none (absent) | lacks, needed | test of `src/app/admin/tenants/[id]/tenant-detail-client.tsx`, goes with it |
| `src/app/admin/tenants/[id]/tenant-detail-client.tsx` | A +342/-0 | none (absent) | lacks, needed | platform-admin tenant detail: suspend/resume, update, quotas and quota check, DEK status and rotate, barrier init/seal/unseal, sync; the console calls none of these but UpdateQuotas. Barrier calls need the branch's JS SDK tenant-service additions (main's SDK lacks initBarrier/sealBarrier/unsealBarrier) |
| `src/app/admin/tenants/confirm-dialog.tsx` | A +59/-0 | none (absent) | lacks, needed | confirm step before suspend/delete on the admin tenants pages |
| `src/app/admin/tenants/page.test.tsx` | A +175/-0 | none (absent) | lacks, needed | test of `src/app/admin/tenants/page.tsx`, goes with it |
| `src/app/admin/tenants/page.tsx` | A +221/-0 | none (absent) | lacks, needed | platform-admin tenant list: list, create, delete and find by name (TenantService); the console has no admin tenants page and never calls GetTenantByName |
| `src/app/admin/tenants/tenant-state.ts` | A +9/-0 | none (absent) | lacks, needed | tenant state labels for the admin tenants pages |
| `src/app/invite/page.test.tsx` | A +63/-0 | none (absent) | equivalent | test of `src/app/invite/page.tsx`, goes with it |
| `src/app/invite/page.tsx` | A +107/-0 | none (absent) | equivalent | invite landing with the token in the query; same flow as `(auth)/invite/[token]`, covered by the console's `app/auth/webauthn/page.tsx` |
| `src/app/(dashboard)/attestation/[id]/page.test.tsx` | A +62/-0 | none (absent) | lacks, needed (test) | unit test of `src/app/(dashboard)/attestation/[id]/page.tsx`, which the console has byte-identical; console tests of it: none |
| `src/app/(dashboard)/attestation/collect/page.test.tsx` | A +62/-0 | `web/src/app/(dashboard)/attestation/collect/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/attestation/collect/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/attestation/collect/page.tsx` | A +207/-0 | `web/src/app/(dashboard)/attestation/collect/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/attestation/collect/plan.test.ts` | A +44/-0 | none (absent) | obsolete | tests the collect plan helper of the branch's collect page; the console's `attestation/collect/page.tsx` (#2038 rows) is newer, with its own `page.test.tsx` |
| `src/app/(dashboard)/attestation/eventlogs/page.test.tsx` | A +348/-0 | `web/src/app/(dashboard)/attestation/eventlogs/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/attestation/eventlogs/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/attestation/manifests/page.test.tsx` | A +199/-0 | `web/src/app/(dashboard)/attestation/manifests/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/attestation/manifests/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/attestation/quotes/page.test.tsx` | A +217/-0 | `web/src/app/(dashboard)/attestation/quotes/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/attestation/quotes/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/attestation/verify/page.test.tsx` | A +192/-0 | `web/src/app/(dashboard)/attestation/verify/page.test.tsx` (console newer) | lacks, needed | test of `verify/page.tsx` (no verdict without a stored one), goes with it; the console's own `verify/page.test.tsx` tests its older behaviour |
| `src/app/(dashboard)/attestation/verify/page.tsx` | M +29/-34 | `web/src/app/(dashboard)/attestation/verify/page.tsx` (console newer) | lacks, needed | the verification history no longer shows a made-up `passed` for every signed manifest: each row is `unverified` until a stored verdict exists (Codex #1675); the console's copy still derives `passed` from the signature (the branch diff applies to it) |
| `src/app/(dashboard)/ca/bundle/page.test.tsx` | A +160/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/ca/bundle/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/ca/certificates/[id]/page.test.tsx` | A +52/-0 | none (absent) | lacks, needed (test) | unit test of `src/app/(dashboard)/ca/certificates/[id]/page.tsx`, which the console has byte-identical; console tests of it: none |
| `src/app/(dashboard)/ca/certificates/page.test.tsx` | A +351/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/ca/certificates/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/ca/crl/page.test.tsx` | A +196/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/ca/crl/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/ca/eab/[id]/eab-detail-client.tsx` | A +198/-0 | none (absent) | obsolete | one EAB credential's detail and revoke; the console's `ca/eab/page.tsx` (#2050: create, list, get, revoke, delete) covers it |
| `src/app/(dashboard)/ca/eab/[id]/page.tsx` | A +9/-0 | none (absent) | obsolete | route wrapper of `eab-detail-client.tsx`, goes with it |
| `src/app/(dashboard)/ca/eab/page.test.tsx` | A +121/-0 | `web/src/app/(dashboard)/ca/eab/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/ca/eab/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/ca/eab/page.tsx` | A +407/-0 | `web/src/app/(dashboard)/ca/eab/page.tsx` (console newer) | equivalent | the console's copy (#2050) is newer and validates a credential; the branch's verdict-to-credential binding fix (`ea9072b58a`) was not checked line by line against it |
| `src/app/(dashboard)/ca/page.tsx` | A +118/-0 | none (absent) | lacks, needed | CA overview from CAService.GetInfo (CA identity and status); no console page calls the CA's GetInfo (console calls only TPM GetInfo) |
| `src/app/(dashboard)/ca/requests/page.test.tsx` | A +291/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/ca/requests/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/ca/sign/page.tsx` | A +169/-0 | none (absent) | lacks, needed | signs a pasted CSR (CAService.SignCSR); the console has no CSR signing page, and main's JS SDK lacks signCSR: needs the branch's `sdk/javascript` ca-service addition |
| `src/app/(dashboard)/ca/verify/page.tsx` | A +123/-0 | none (absent) | lacks, needed | verifies a pasted certificate against the CA (CAService.VerifyCertificate, in main's JS SDK); no console page calls it |
| `src/app/(dashboard)/compute/containers/[id]/container-detail-client.tsx` | A +300/-0 | `web/src/app/(dashboard)/compute/containers/[id]/container-detail-client.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/compute/containers/[id]/page.tsx` | A +9/-0 | `web/src/app/(dashboard)/compute/containers/[id]/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/compute/containers/page.test.tsx` | A +242/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/compute/containers/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/compute/images/page.test.tsx` | A +200/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/compute/images/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/compute/images/page.tsx` | M +36/-20 | `web/src/app/(dashboard)/compute/images/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/compute/migrations/page.test.tsx` | A +176/-0 | `web/src/app/(dashboard)/compute/migrations/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/compute/migrations/page.tsx`; the console's copy is newer (row PRs); console tests: `page.test.tsx` |
| `src/app/(dashboard)/compute/migrations/page.tsx` | A +337/-0 | `web/src/app/(dashboard)/compute/migrations/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/compute/registry/page.test.tsx` | A +242/-0 | `web/src/app/(dashboard)/compute/registry/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/compute/registry/page.tsx`; the console's copy is newer (row PRs); console tests: `page.status-error.test.tsx`, `page.tags-error.test.tsx`, `page.test.tsx` |
| `src/app/(dashboard)/compute/snapshots/page.test.tsx` | A +265/-0 | `web/src/app/(dashboard)/compute/snapshots/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/compute/snapshots/page.tsx`; the console's copy is newer (row PRs); console tests: `page.service-state.test.tsx`, `page.test.tsx` |
| `src/app/(dashboard)/compute/vms/[id]/vm-detail-client.tsx` | M +121/-25 | `web/src/app/(dashboard)/compute/vms/[id]/vm-detail-client.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/compute/vms/[id]/vm-operations.test.tsx` | A +104/-0 | none (absent) | obsolete | test of `compute/vms/[id]/vm-operations.tsx`, goes with it |
| `src/app/(dashboard)/compute/vms/[id]/vm-operations.tsx` | A +319/-0 | none (absent) | obsolete | VM operations panel on `use-vm-operations.ts`; the console's `compute/vms/[id]/vm-detail-client.tsx`, `vm-disks-card.tsx` and `use-vm-migration.ts` (#2044, #2045) make the same calls |
| `src/app/(dashboard)/compute/vms/page.test.tsx` | A +255/-0 | `web/src/app/(dashboard)/compute/vms/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/compute/vms/page.tsx`; the console's copy is newer (row PRs); console tests: `page.service-state.test.tsx`, `page.test.tsx` |
| `src/app/(dashboard)/devices/[id]/device-detail-client.tsx` | M +24/-19 | `web/src/app/(dashboard)/devices/[id]/device-detail-client.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/bmc/[profileID]/bmc-profile-client.tsx` | A +390/-0 | none (absent) | equivalent | per-profile BMC page (boot device, virtual media, provision); the console's `devices/bmc/page.tsx` with its profile switch and `hooks/use-bmc-boot-media.ts`, `use-bmc-status.ts` (#2039, #2040, #2430) make the same calls |
| `src/app/(dashboard)/devices/bmc/[profileID]/page.tsx` | A +9/-0 | none (absent) | equivalent | route wrapper of `bmc-profile-client.tsx`, goes with it |
| `src/app/(dashboard)/devices/bmc/[profileID]/users/bmc-users-client.test.tsx` | A +127/-0 | none (absent) | equivalent | test of `devices/bmc/[profileID]/users/bmc-users-client.tsx`, goes with it |
| `src/app/(dashboard)/devices/bmc/[profileID]/users/bmc-users-client.tsx` | A +524/-0 | none (absent) | equivalent | BMC users and web certificate (create, delete, password, privilege, ReplaceWebCertificate); the console's BMC page and `components/features/bmc/bmc-users-card.tsx` (#2040) make the same calls and keep the connection account |
| `src/app/(dashboard)/devices/bmc/[profileID]/users/page.tsx` | A +9/-0 | none (absent) | equivalent | route wrapper of `bmc-users-client.tsx`, goes with it |
| `src/app/(dashboard)/devices/bmc/page.tsx` | A +80/-0 | `web/src/app/(dashboard)/devices/bmc/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/idevid/[id]/idevid-detail-client.tsx` | M +24/-19 | `web/src/app/(dashboard)/devices/idevid/[id]/idevid-detail-client.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/idevid/page.tsx` | M +37/-31 | `web/src/app/(dashboard)/devices/idevid/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/lookup/page.test.tsx` | A +159/-0 | `web/src/app/(dashboard)/devices/lookup/page.test.tsx` (console newer) | obsolete | written against the merge-base `src/app/(dashboard)/devices/lookup/page.tsx`; the console's copy is newer (row PRs); console tests: `page.count.test.tsx`, `page.test.tsx` |
| `src/app/(dashboard)/devices/lookup/page.tsx` | A +394/-0 | `web/src/app/(dashboard)/devices/lookup/page.tsx` (console newer) | equivalent | the console's copy (#2049) is newer; the branch's Codex fix (`b6c012ba12`) drops pasted-evidence attestation from lookup, and the console's lookup never calls AttestDevice (only `device-attest-card.tsx` does) |
| `src/app/(dashboard)/devices/templates/[id]/page.test.tsx` | A +35/-0 | none (absent) | lacks, needed (test) | unit test of `src/app/(dashboard)/devices/templates/[id]/page.tsx`, which the console has byte-identical; console tests of it: none |
| `src/app/(dashboard)/devices/templates/page.test.tsx` | A +574/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/devices/templates/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-fetch.test.tsx`, `page.capability-gate.test.tsx` |
| `src/app/(dashboard)/devices/templates/page.tsx` | M +117/-7 | `web/src/app/(dashboard)/devices/templates/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/templates/template-dialogs.test.tsx` | A +165/-0 | none (absent) | obsolete | test of `devices/templates/template-dialogs.tsx`, goes with it |
| `src/app/(dashboard)/devices/templates/template-dialogs.tsx` | A +520/-0 | none (absent) | obsolete | create/edit template dialogs; the console's `devices/templates/[id]/edit` and `[id]/create-profile` pages (#2047 rows) replace them |
| `src/app/(dashboard)/devices/vtpm/[id]/page.test.tsx` | A +37/-0 | none (absent) | lacks, needed (test) | unit test of `src/app/(dashboard)/devices/vtpm/[id]/page.tsx`, which the console has byte-identical; console tests of it: none |
| `src/app/(dashboard)/devices/vtpm/[id]/vtpm-detail-client.tsx` | M +40/-27 | `web/src/app/(dashboard)/devices/vtpm/[id]/vtpm-detail-client.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |
| `src/app/(dashboard)/devices/vtpm/bundles/[id]/bundle-detail-client.test.tsx` | A +168/-0 | none (absent) | equivalent | test of `devices/vtpm/bundles/[id]/bundle-detail-client.tsx`, goes with it |
| `src/app/(dashboard)/devices/vtpm/bundles/[id]/bundle-detail-client.tsx` | A +215/-0 | none (absent) | equivalent | vTPM bundle detail (state, start/stop, PCR read/extend, quote, seal/unseal, validate); the console's `devices/vtpm/[id]/vtpm-detail-client.tsx` and `tpm/vtpm/[id]/vtpm-runtime-client.tsx` (#2072) cover them |
| `src/app/(dashboard)/devices/vtpm/bundles/[id]/page.tsx` | A +9/-0 | none (absent) | equivalent | route wrapper of `bundle-detail-client.tsx`, goes with it |
| `src/app/(dashboard)/devices/vtpm/bundles/page.tsx` | A +149/-0 | none (absent) | equivalent | vTPM bundle list over REST; the console's `devices/vtpm/page.tsx` and `vtpm-import-dialog.tsx` (#2071, #2072 rows) list, create and import bundles on the JS SDK |
| `src/app/(dashboard)/devices/vtpm/page.test.tsx` | A +325/-0 | none (absent) | obsolete | written against the merge-base `src/app/(dashboard)/devices/vtpm/page.tsx`; the console's copy is newer (row PRs); console tests: `page.capability-gate.test.tsx`, `page.state-filter.test.tsx` |
| `src/app/(dashboard)/devices/vtpm/templates/page.tsx` | A +321/-0 | `web/src/app/(dashboard)/devices/vtpm/templates/page.tsx` (console newer) | equivalent | the console's copy was rewritten by the row PRs; the branch diff does not apply |

## Total

To be written when every directory is done.
