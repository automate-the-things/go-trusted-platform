# Row #1665 branch: the Go changes main lacks

Read-only inventory of `row/1665-ui-attestation` (tip `9edd5705f8`, the
"row #1665 blocked here: web/ is gone from main" wip commit) against
`origin/main` at `63532d1279`. Issue #3353, SPEC row: web.

## Method

- Merge base: `70d103dfe1` (2026-11-17). The branch is 130 commits past
  it, and main is 557 commits past it.
- Scope: every `*.go`, `go.mod` and `go.sum` path outside `web/` that
  `git diff 70d103dfe1 origin/row/1665-ui-attestation` touches. That is
  50 Go files, +3437 / -329 lines. go.mod and go.sum are unchanged.
- Twelve commits touch those files. All of them are in the list below.
- Checks run on each file:
  1. Patch-id per commit and per file, compared with every main commit
     since the merge base that touches the same files. No whole commit
     matches. 24 file patches match main's `edf90d2ff3` "feat(ui): Go
     backend for the UI epic (split 1/5 of #1675) (#2021)", and one
     matches `9778ecdaef`.
  2. `git apply --check -R` of the branch's net per-file diff on main.
     When it applies, main already holds the branch's exact change.
  3. A three-way `git merge-tree` of main and the branch. Every file it
     leaves different from main (conflict hunks or a clean add) was read
     side by side with main's current code.

`edf90d2ff3` (#2021) is the squashed landing of the branch's
`row/1665-ui-eab-p1-go-backend` work. It also carries the later BMC,
compute, SDN and vTPM Codex fixes. The branch still has the pre-squash
copies of those changes, so most of the merge-tree residue comes from old
code meeting newer code on main. It is not missing work.

## Commits

| Commit | Subject (short) | Go content |
|---|---|---|
| `e9bb76d28a` | Go backend for the UI epic | 44 files, the bulk |
| `922b2144eb` | test(web,sdn) Codex r5 | sdn_service_test.go |
| `83977273a2` | fix(web,sdn) Codex r5 P1 | sdn_service.go, mcp_sdn_policy_test.go |
| `287707fa65` | test(sdn,compute) | sdn policy flow test, vm_receive_test.go |
| `89a68b95b9` | fix(sdn,compute) restore policy, adopt receivers | sdn_service.go, vm_receive.go(+test) |
| `2eb9c7ccdb` | merge p3 into p4 | no Go change of its own: re-carries `287707fa65` and `89a68b95b9` from its second parent `e482ea1f2c` |
| `d25cec7256` | test(bmc,web) connection account | bmc errors.go, service_user_bmc_test.go |
| `a7b1fc4950` | fix(bmc,web) connection account | bmc service_user.go |
| `021b6667cc` | test(bmc) connection account, occupied slot | service_user_bmc_test.go |
| `6502b4dac0` | fix(bmc) privilege guard, serialize create | errors.go, service.go, service_user.go |
| `74b89d6f67` | test(bmc) bounded slot locks | export_test.go, service_user_bmc_test.go |
| `a0645adb2c` | fix(bmc) striped slot locks | service.go |

## Verdict key

- **Identical**: main has the branch's exact change (patch-id match or a
  clean reverse apply).
- **Equivalent**: main has the same behaviour in newer code. Usually
  `#2021` landed it and later main work evolved it.
- **UI-only / superseded**: served only the deleted UI, or main later made
  a different decision on purpose.
- **Needed**: main lacks it and it still applies. **No file is in this
  class.**

Line counts are the branch's net change against the merge base (+added
/ -removed).

## pkg/api/daemon

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| daemon.go | +40/-26 | e9bb76d28a | Equivalent: `d.bmcRestHandler` and `BMCRestHandler()` (daemon.go ~228, ~3692) are built whenever the BMC service exists (#2021, #2039). The merge residue is the branch's older wiring block. | No |
| eab_grpc_service_test.go | +16/-0 | e9bb76d28a | Equivalent: same test, which main now calls with `operatorContext()` (#2021 patch-id match). | No |
| idevid_grpc_service.go | +22/-2 | e9bb76d28a | Identical: patch-id matches #2021. The IAK CSR nil-IDevID guard is at line ~382. merge-tree only re-adds it at the old offset. | No |
| idevid_grpc_service_test.go | +72/-2 | e9bb76d28a | Identical (#2021) | No |
| mcp_idevid_test.go | +4/-0 | e9bb76d28a | Identical (#2021) | No |
| mcp_sdn_policy_test.go | +5/-1 | 83977273a2 | Equivalent: main's `newPolicySDNService` fixture was rewritten for the cookie-owned policy flows. | No |
| sdn_service.go | +145/-56 | e9bb76d28a, 83977273a2, 89a68b95b9 | Equivalent and stronger. #2021, `458f48b5b5` (#2360) and later SDN work rewrote `applyPolicy`. It translates every rule first (InvalidArgument), refuses an unresolved bridge (NotFound), and on an AddFlow failure rolls back, then restores the replaced and adopted flows (`removePolicyFlows`, `restorePolicyFlows`, `markPolicyError`). It also adds flow cookies and the policy store. The branch's `policyRuleMatch`, `policyProtocolMatch` and match-string `DeleteFlow` design was replaced by `policyRuleFlowMatch` and owned strict deletes. | No |
| sdn_service_policy_flow_test.go (new) | +194/-0 | e9bb76d28a, 287707fa65 | Absent on main, but main covers every case. ProtocolMatchesTheFlowGrammar → `sdn_apply_policy_prereq_test.go` and `UnparseableMatchIsInvalidArgument`. FailsWhenAFlowIsNotInstalled → `AddFlowFailureIsNotStored` and `FailedAddRollsBackTheFailingFlow`. FailedUpdateRestoresTheActivePolicy → `FailedReapplyRestoresReplacedFlows` and `CanceledReapplyRestoresEveryPriorFlow`. DeletePolicy_UsesTheSameMatch → `DeletePolicy_RemovesOnlyItsOwnFlows`. The file asserts the branch's match-string design, which main dropped. | No |
| sdn_service_test.go | +19/-0 | 922b2144eb | Equivalent: `TestSDNService_ApplyPolicy_RefusesUnresolvedBridge` in `sdn_apply_policy_enforce_test.go`. | No |
| tpm_attrs_simulator_test.go | +19/-0 | e9bb76d28a | Equivalent: main has `TestTPMSimulator_IAKCSRRefusesMissingIDevIDConfig` (#2021) plus a later FIPS test. The residue is main-only code. | No |

## pkg/api/mcp

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| eab_dispatch_test.go | +20/-0 | e9bb76d28a | Identical (#2021) | No |

## pkg/bmc

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| errors.go | +23/-0 | d25cec7256, 6502b4dac0 | Equivalent: `ErrConnectionAccount` and `ErrSlotOccupied` are on main (#2021), along with later Redfish and lookup errors. | No |
| export_test.go | +7/-0 | 74b89d6f67 | Equivalent: patch-id matches #2021. Main later changed the stripes to `chan struct{}` (`UserLockFor` returns a chan). | No |
| ipmi_user.go | +5/-0 | e9bb76d28a | Identical in #2021: the oversized-password refusal before the first write. Main later reworked it. | No |
| ipmi_user_test.go | +43/-0 | e9bb76d28a | Identical in #2021. Main later moved it to `NewSecret` and a five-call create. | No |
| service.go | +12/-0 | 6502b4dac0, a0645adb2c | Equivalent: striped user-slot locks (`userLock`, `userLockStripes`) are on main as channels. | No |
| service_user.go | +65/-9 | a7b1fc4950, 6502b4dac0 | Equivalent and stricter. Main has `refuseConnectionAccount`, slot-occupied create under the profile lock, and anonymous-slot handling. The branch allows `SetUserPrivilege(Administrator)` on the connection account, while main refuses any privilege change on it. | No |
| service_user_bmc_test.go | +153/-4 | d25cec7256, 021b6667cc, 74b89d6f67 | Equivalent: the connection-account, occupied-slot and bounded-lock tests are on main (#2021), along with more tests. | No |

## pkg/cli/commands/tenant

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| run_test.go | +2/-1 | e9bb76d28a | Identical (#2021) | No |

## pkg/compute

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| qemu.go | +3/-0 | e9bb76d28a | Identical (#2021, extended) | No |
| vm_receive.go | +214/-4 | e9bb76d28a, 89a68b95b9 | Equivalent and stronger: receiver lifetime renewal and adoption of committed receivers landed in #2021 (+463). Main replaced the branch's `Transferring() bool` with `TransferState()` plus a grace period for a completed transfer. It also gives an adopted VM a destination config, console socket and serial log (`d2c0a0829d`, #3289). `qemuIncomingReceiver.VM()` is on main. | No |
| vm_receive_test.go | +349/-1 | e9bb76d28a, 287707fa65, 89a68b95b9 | Equivalent: main has the same tests (expiry, active-transfer renewal, commit adopts) in `vm_receive_*_test.go`, built on running fake VMs. | No |

## pkg/daemon/commands

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| serve.go | +3/-0 | e9bb76d28a | Identical: `params.BMCRestHandler = platformDaemon.BMCRestHandler()` (serve.go ~1461) | No |

## pkg/device

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| profile_service.go | +14/-0 | e9bb76d28a | Identical (#2021) | No |
| profile_service_test.go | +56/-0 | e9bb76d28a | Identical in #2021. Main later moved the fixture addresses to RFC 5737 (198.51.100.x). | No |

## pkg/tenant

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| manager.go | +51/-26 | e9bb76d28a | Identical (#2021) | No |
| manager_test.go | +125/-4 | e9bb76d28a | Identical (#2021) | No |

## pkg/testutil

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| routeclaims.go | +0/-1 | e9bb76d28a | Identical (`9778ecdaef`) | No |
| socktest/socktest.go | +46/-0 | e9bb76d28a | Identical (#2021) | No |
| socktest/socktest_test.go | +67/-0 | e9bb76d28a | Identical (#2021) | No |

## pkg/vtpm

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| archive.go | +122/-93 | e9bb76d28a | Equivalent and stronger: #2021 (+316/-107) has the import entry limit (`ErrArchiveTooManyEntries`, archive.go ~374), the bounded spool (`maxCompressedBytes`), the staging prefix, duplicate-destination refusal and cleanup. | No |
| archive_test.go | +518/-0 | e9bb76d28a | Identical (#2021) | No |
| errors.go | +20/-0 | e9bb76d28a | Identical (#2021) | No |

## pkg/webservice

| File | +/- | Commits | Main | Still applies? |
|---|---|---|---|---|
| placeholder_fallback_test.go | +37/-0 | e9bb76d28a | Identical (#2021) | No |
| webserver_v1.go | +31/-11 | e9bb76d28a | Identical (#2021) | No |
| v1/registry.go | +10/-0 | e9bb76d28a | Equivalent: `RestHandlerRegistry.BMCRestHandler()`, the `RegistryParams.BMCRestHandler` field and its getter (registry.go ~1125, ~1365, ~2527). | No |
| v1/router.go | +63/-0 | e9bb76d28a | Equivalent, with a deliberate difference. Main's `bmcRoutes` (#2039) mounts the BMC routes behind the admin role plus a per-route `bmc:` scope, for system-tenant sessions only, because BMC profiles carry no tenant. The branch's `bmcProfileTenantGate` also admits the admin of the profile's owning tenant. Main chose the stricter rule. | No |
| v1/router/bmc.go | +128/-0 | e9bb76d28a | Equivalent: main's `BMCRouter.RegisterRoutes` registers the same routes behind `requireScope`, and `bmcwebsvc.RegisterRoutes` does the mounting. | No |
| v1/router/coverage_964_test.go | +203/-0 | e9bb76d28a | Equivalent: the same test is on main (#2021), along with the Enable/DisableUser and ProvisioningConfigured stubs. | No |
| v1/router_authz_test.go | +7/-5 | e9bb76d28a | Equivalent: main's `newGatedTestRouter` sets `bmcHandler = &countingBMCHandler{}` unless `withoutBMC`. | No |
| v1/router_bmc_test.go | +187/-0 | e9bb76d28a | Equivalent: main has the test (#2021, +364), rewritten for system-tenant-only access with scopes. | No |
| v1/router_registry_test.go | +12/-0 | e9bb76d28a | Equivalent: `testHandlerRegistry.bmcHandler`, `BMCRestHandler()` and `stubBMCHandler` are on main. | No |
| v1/rest/compute/handlers.go | +13/-2 | e9bb76d28a | Equivalent in #2021 (patch-id). The branch sets `migrateReplyWindow` to 1 h to match the deleted UI's `MIGRATION_TIMEOUT_MS` (web/src/hooks/use-vm-operations.ts). Main uses 2 h. UI-only. | No |
| v1/rest/compute/handlers_deadline_test.go | +10/-3 | e9bb76d28a | Identical in #2021. Main later gave the stub a `Status`. | No |
| v1/rest/eab/handlers_test.go | +10/-0 | e9bb76d28a | Identical (#2021) | No |
| v1/rest/iam/adapter.go | +62/-33 | e9bb76d28a | ListTenants (local paging, sorted by ID, real total) and UpdateTenant (`DisplayName: req.Name`) are Equivalent (adapter.go ~564, ~579, ~593). TestPolicy is Superseded: the branch calls the SDK's `Policy().Simulate` over the whole policy set, while main uses a named-policy `Policy().Test` (`PolicyName`, `testPolicyResponseFromSDK`) from #2551, the IAM policy test page, pinned by `TestIAMGRPCTestPolicyKeepsPolicyTest`. The Simulate variant served only the deleted UI's inline-check form. | No |
| v1/rest/iam/coverage_964_test.go | +140/-44 | e9bb76d28a | Equivalent for the tenant parts. The Simulate fake and its tests go with the superseded TestPolicy change. | No |
| v1/rest/idevid/ldevid_test.go | +18/-0 | e9bb76d28a | Identical (#2021) | No |
| v1/rest/tenant/handlers.go | +31/-1 | e9bb76d28a | Identical (#2021) | No |
| v1/rest/tenant/handlers_test.go | +21/-0 | e9bb76d28a | Identical (#2021) | No |

## Total

| Package | Files | Branch +/- | Identical | Equivalent | UI-only / superseded | Needed |
|---|---|---|---|---|---|---|
| pkg/api/daemon | 10 | +536/-87 | 3 | 7 | 0 | 0 |
| pkg/api/mcp | 1 | +20/-0 | 1 | 0 | 0 | 0 |
| pkg/bmc | 7 | +308/-13 | 2 | 5 | 0 | 0 |
| pkg/cli/commands/tenant | 1 | +2/-1 | 1 | 0 | 0 | 0 |
| pkg/compute | 3 | +566/-5 | 1 | 2 | 0 | 0 |
| pkg/daemon/commands | 1 | +3/-0 | 1 | 0 | 0 | 0 |
| pkg/device | 2 | +70/-0 | 2 | 0 | 0 | 0 |
| pkg/tenant | 2 | +176/-30 | 2 | 0 | 0 | 0 |
| pkg/testutil | 3 | +113/-1 | 3 | 0 | 0 | 0 |
| pkg/vtpm | 3 | +660/-93 | 2 | 1 | 0 | 0 |
| pkg/webservice | 17 | +983/-99 | 7 | 9 | 1 (rest/compute handlers.go: 1 h UI window) | 0 |
| **All** | **50** | **+3437/-329** | **25** | **24** | **1** | **0** |

The IAM TestPolicy-to-Simulate hunk inside `rest/iam/adapter.go` (about
40 lines, plus about 90 lines of its test fake) is also superseded. Its
file is counted as Equivalent because the rest of that file's change is
on main.

**Still needed: none.** Every Go change on `row/1665-ui-attestation`
outside `web/` is on main, either identical or in an equivalent, usually
stronger, form. The leftover hunks either served the deleted UI (the 1 h
migrate window, Simulate-based policy test) or lost to a stricter decision
made on main:

- BMC routes are system-tenant only, with no access for the owning
  tenant's admin.
- Any privilege change on the BMC connection account is refused.
- SDN policy flows are cookie-owned rather than deleted by match string.

None of those should be carried forward. With `web/` gone (#3127, ruling
2008), the branch holds no Go work that main needs.

Refs #3353
