# Certificate Lifecycle -- Operator Runbook

> **Status: REFERENCE** · Last verified: 2026-12-23
> How platformd issues, registers and renews its managed TLS certificates (`pkg/app` cert targets and the renewal job).

How the platform issues, deploys, and renews TLS certificates for
its managed identities (webservices + BMCs), and how operators
intervene when the automatic flow needs a nudge.

## TL;DR

1. Platform config declares cert-managed identities (webservice
   `Certificate:` blocks; BMC `certificate:` block).
2. At platformd boot, each identity is issued an initial cert via
   the embedded ACME client (dns-01 for BMC; any challenge type
   for webservice) and deployed to its endpoint.
3. Each managed cert is registered as a `CertTarget` in
   `app.CertTargets`.
4. A single scheduler job `platform.cert-renewal.<nodeID>` fires
   daily at 02:00, sweeps the registry, and re-issues anything within
   30 days of expiry. It is registered only on the embedded deployment;
   a node backed by a remote go-quicbaas schedules no renewal (see
   [Where the renewal job runs](#where-the-renewal-job-runs)).
5. The job is pinned to its owning node via `NodeAffinity` so
   a 3-node cluster renews each node's own certs independently.

## Managed identities

| Kind | Where configured | Issuance trigger |
|---|---|---|
| `CertKindWebservice` | `WebServices` list in platform YAML | `App.InitWebServer()` at boot |
| `CertKindBMC` | `bmc:` block in platform YAML | `initBMCCertManagement`, called from `App.InitCertManagement()` at boot |
| `CertKindNTS` | `ntp.serve.nts` in platform YAML | `App.RegisterNTSCertTarget()` at boot (`pkg/daemon/commands/cert_renewal_wiring.go`) |
| `CertKindDaemon` | Always, when a TLS transport is enabled (target `daemon.platformd`) | `applyDaemonTLSIdentity` via `App.RegisterCertTarget()` at boot (`pkg/daemon/commands/serve.go`); see [`../daemon/architecture.md`](../daemon/architecture.md) §Daemon TLS identity renewal while running |

A new kind is added to `validCertKinds` in `pkg/app/cert_targets.go`;
the sweep itself treats every kind the same.

## The renewal job

Created once per node by `RegisterCertRenewal` during
`App.InitCertManagement`:

```
Name:         platform.cert-renewal.<nodeID>
Handler:      platform.cert-renewal
JobType:      Recurring
Schedule:     "0 2 * * *"       (02:00 daily)
NodeAffinity: <nodeID>          (runs on this node only)
OwnerType:    System
Timeout:      30m
MaxRetries:   3
```

**`NodeAffinity` is mandatory** for correctness. Without it, in a
3-node cluster the scheduler would fire the job on all three nodes
simultaneously (see "Cluster scheduling" in
[BMC TLS](../architecture/bmc-tls.md)).

## Boot wiring

`App.InitCertManagement` is called, through `initCertManagement`
(`pkg/daemon/commands/cert_renewal_wiring.go`), from **both** platformd boot paths in
`pkg/daemon/commands/serve.go` — `runWithWebservices` and `runDaemonOnly`. A node
with a `bmc:` block but no `webservices` takes the daemon-only path, and its BMC
certificate still needs renewing.

Both call sites sit **after** `App.ServiceRegistry()`, and that ordering is
load-bearing in two directions:

- after `InitWebServer` / `LoadCA`, so webservice targets are already registered
  and there is a CA to reissue with;
- after `App.ServiceRegistry()`, which is what lazily materializes the DAO factory
  — and therefore the scheduler engine — and assigns `App.DNSService`. BMC cert
  init passes `App.DNSService` as its dns-01 updater, so scheduling any earlier
  either finds no scheduler and skips renewal outright, or hands BMC ACME
  issuance a nil DNS updater. Both failures are silent.

`pkg/arch/cert_renewal_wiring_test.go` fails the build if either call site moves
ahead of the registry.

Webservice targets register themselves in `initWebServiceKeyAttributes` on the
`certLoaded` tail, which every path reaches — including the `goto certLoaded`
jumps taken on an ordinary restart, when the CA already holds the certificate.
Registration must stay on that tail: if it moves back under the issuance branch,
restarted nodes register nothing and the sweep silently renews nothing.

Scheduling failure is **warn-and-continue**, not fatal: a node that cannot
schedule renewal is degraded, not broken, and refusing to boot would take a
serving node down over a future problem. The failure is otherwise invisible, so
the warnings name the consequence outright. Grep the boot log for these:

```
certificate renewal NOT scheduled: ...    # no sweep at all on this node
cert renewal: cannot ... cert target ...  # one identity excluded from the sweep
```

Either line means certificates will run to expiry with nothing renewing them.
The healthy boot line is `certificate renewal scheduled`.

## What the sweep verifies against

A webservice target's `Current` dials the webservice's `bind-host`, or loopback
when it binds every interface (an empty or unspecified `bind-host`): a webservice
pinned to one interface does not listen on `127.0.0.1`, so a loopback dial there
would fail every read and nothing would renew it. The dial sets `ServerName` to
the service's configured DNS identity — certificates are issued for that name,
never for the dialed address, so an unset `ServerName` fails hostname
verification before `NotAfter` is read and the target is recorded failed forever.

The verification roots follow the **issuance mode**. A webservice that opts in to
a public ACME directory serves a certificate signed by that public CA, so the
sweep verifies it against the system pool (with the platform root still included,
for a service that has not completed its first ACME order yet). Locally-issued
webservices verify against the platform pool. One predicate,
`webServiceUsesPublicACME`, decides both issuance and verification so the two
cannot drift apart.

## When a target is due

Expiry is the default trigger: a certificate within `Threshold` of `NotAfter` is
reissued. It is not the only one.

`CertTarget.DueOverride` lets a target report itself due for reasons expiry
cannot express, and it is consulted on **both** outcomes of `Current`:

| `Current` returns | Sweep behaviour |
|---|---|
| a certificate, not near expiry | `DueOverride(cert, nil)` decides; BMC targets say "due" when the certificate does not chain to the configured issuer or does not match the configured identity |
| a certificate, near expiry | reissued on expiry; no override consulted |
| an error, or no certificate | `DueOverride(nil, err)` decides; BMC targets say "due", because an endpoint serving nothing readable is the one that most needs issuing |
| an error, no `DueOverride` | recorded `failed` — webservice targets take this path, since an unreachable service is not fixed by reissuing its certificate |

The last two rows are what let a BMC **converge**. Boot-time provisioning is
non-fatal, so something has to recover a device that was unreachable or whose
deploy failed at startup. Without the override on the error path, the sweep would
re-read and re-fail that target every day for the life of the process.

Renewals not explained by expiry carry a `due_reason` in the job's result
payload, so the audit trail never shows a rotation with no stated cause.

## Renewal vs rotation: putting the new certificate into service

Issuing a replacement into the CA is **not** enough. `ca.ServerTLSConfig` returns
`Certificates: []tls.Certificate{...}` — a static snapshot taken when the
listener starts — so a certificate replaced in the CA is not the certificate
clients receive.

`issueWebServiceCertificate` therefore calls `App.installWebServiceCert`, which
invokes the installer the running server registered at startup
(`WebServerV1.ReloadCertificate` via `App.RegisterWebServiceCertInstaller`). That
rebuilds the certificate from the CA and hands it to the listener's
`CertReloader`, so it is served on the next handshake with no restart and no
dropped connections.

Without that step renewal degrades into a **daily re-issue loop**: the sweep
issues a certificate, the endpoint keeps serving the previous one, so the next
sweep reads the same near-expiry certificate and issues again — every day, until
the served certificate expires and TLS breaks. Both ends of the seam are guarded
by `pkg/arch/cert_renewal_wiring_test.go`.

The two issuance paths treat installation failure differently, and the split is
the whole point:

| Path | Policy | Why |
|---|---|---|
| Boot (`InitWebServer`) | `installOptional` | The listener does not exist yet, so there is no installer to call and none is expected. Failing here would stop a node booting over a listener that has not started. |
| Renewal (`Reissue`) | `installRequired` | The sweep records the target's outcome from this return value. Reporting success while the endpoint still serves the expiring certificate is a renewal that did not happen, logged as one that did. |

Under `installRequired` a missing or failing installer returns
`ErrCertInstallerMissing` / `ErrCertInstallFailed`, so the target is recorded
`failed` and retried on the next sweep rather than marked renewed.

The reload rebuilds through the **same** `buildTLSConfig` the listener started
with, so a service configured with `certificate.acme.cross_sign` keeps its
cross-signed chain. Building the replacement separately would swap it for an
ordinary chain on the first rotation and break every client relying on that trust
path — silently, and only after the first renewal.

BMC targets do not need this. Their `Reissue` deploys to the device itself
(`ReplaceWebCertificate`), so issuance and installation are the same step.

## Sweep robustness

One target cannot take down the rest, and the sweep is honest about why it
stopped. Both properties matter because this runs unattended, once a day.

- **A panicking target is isolated.** `Current` and `Reissue` call out to
  deployers, ACME clients and BMC transports; a panic in any of them is recovered
  per target, recorded as `failed` with the panic text, and the remaining targets
  are still swept. It is recorded rather than swallowed so it stays visible in the
  job history.
- **Cancellation stops the sweep without slandering the targets — and without
  claiming success.** The job carries a timeout and the daemon can shut down
  mid-sweep. Remaining targets are left unevaluated rather than recorded
  `failed`, so a cancellation cannot read as a fleet-wide certificate outage.
  But the sweep also returns `ErrCertRenewalSweepIncomplete`, and the handler
  fails the job with it, because those certificates were never checked. Both
  halves matter: recording them `failed` invents an outage, while returning
  silently reports a clean tick over work that never ran — and the scheduler
  would not retry it.
- Targets are read from a registry `Snapshot`, so registration during a sweep
  cannot race it, and results are sorted by name for a stable audit trail.

## Tuning knobs

| Knob | Default | Where |
|---|---|---|
| Cron schedule | `0 2 * * *` | `DefaultCertRenewalSchedule` or `CertRenewalRegistration.Schedule` |
| Renewal threshold | 30 days | `DefaultCertRenewalThreshold` or `CertRenewalRegistration.Threshold` |
| Job timeout | 30m | `DefaultCertRenewalTimeout` or `CertRenewalRegistration.Timeout` |
| Max retries | 3 | `CertRenewalRegistration.MaxRetries` |

These are Go constants and `CertRenewalRegistration` fields passed to
`RegisterCertRenewal`; no platform configuration key sets them.

**The stored job is preserved, not reconciled.** The renewal *threshold* lives
in the handler closure, which is rebuilt every boot. The **schedule, timeout and
max-retries** are stored in the scheduler job when it is first created, and a
later boot leaves that job alone. When the stored values differ from the ones
the running build registers, boot logs a WARN naming both. The
`platformctl scheduler` commands cannot reach this job (see below).

## Where the renewal job runs

Automatic renewal does not go through the SDK. `initCertManagement`
(`pkg/daemon/commands/cert_renewal_wiring.go`) asks
`App.CertManagementScheduler()` (`pkg/app/bmc_cert_init.go`) for the scheduler
engine of the **in-process** go-quicbaas service, and `RegisterCertRenewal`
registers both the handler and the job on that engine. The sweep therefore runs
only on the default embedded deployment.

⚠️ **A node backed by a remote go-quicbaas renews nothing.** On a remote
transport the storage client holds no in-process service: `Client.Service()`
(`pkg/storage/quicbaas/client.go`) returns nil, because the remote `Start` sets
only the SDK client. `CertManagementScheduler()` then returns nil, and boot logs
`certificate renewal NOT scheduled: no scheduler engine available` and returns
before registering either the job or its handler. Every managed certificate on
that node runs to expiry. There is no `platform.cert-renewal.<nodeID>` job for
the remote scheduler to list, trigger, pause or update.

On the embedded deployment the job exists, but the `platformctl scheduler`
commands cannot reach it. They take a different path:
`appservices.SchedulerService` (`pkg/appservices/scheduler.go`) calls the
go-quicbaas SDK's Scheduler group. The pinned SDK, `sdk/go` v0.12.0-alpha, has no
scheduler handlers in its embedded transport (`transport/embedded`), so `list`,
`trigger`, `history`, `pause`, `resume`, `update` and `delete` fail with the
transport's `UnknownMethodError`.

**A restart does not renew early either.** On boot, a webservice whose
certificate the CA already holds is loaded with `app.CA.PEM` and jumps to
`certLoaded` without reading its expiry (`initWebServiceKeyAttributes`,
`pkg/app/app.go`). A BMC is reissued at boot only when its certificate is
unreadable, or does not chain to the configured issuer or match the configured
identity (`bmcNeedsInitialProvisioning`, `pkg/app/bmc_cert_init.go`, applying the
target's due rule in `pkg/app/bmc_cert.go`); being inside the renewal threshold
does not trigger it. Registering the job does not run the sweep. A restarted
node keeps serving a near-expiry certificate until the next scheduled sweep.

So, on either deployment:

- **Renew now:** there is no way. On an embedded node the next 02:00 sweep
  renews every certificate inside its threshold; on a remote-backed node
  nothing does.
- **Pause renewals:** there is none. On an embedded node the job stays on the
  in-process engine for the life of the process.

## Operator workflows

### Trigger an immediate renewal (no wait for the cron tick)

Not available on any deployment
([Where the renewal job runs](#where-the-renewal-job-runs)): the embedded
transport has no scheduler handlers, and a remote-backed node registers no
renewal job.

### Read the outcome of a sweep

The handler logs `cert-renewal sweep: N renewed, N skipped, N failed (of N targets)`.
Its JSON payload (in `JobResult.Output`) lists per-target
outcomes:

```json
[
  {"name":"webservice.admin",     "kind":"webservice", "action":"skipped",  "days_left":72.4},
  {"name":"bmc.bmc-node-17.int",  "kind":"bmc",        "action":"renewed",  "days_left":12.1},
  {"name":"webservice.tenant-7",  "kind":"webservice", "action":"failed",   "error":"reissue: ACME rate limit"}
]
```

### Pause renewals on a specific node (maintenance)

Not available. The embedded transport rejects the scheduler CLI, and a
remote-backed node has no job to pause.

### Replace a BMC certificate by hand

No command renews one managed certificate ahead of its threshold. For a BMC you
can upload a certificate and key of your own:

```bash
# Uploads the given certificate and key to the BMC directly; it bypasses
# the registry, the scheduler and ACME.
platformctl bmc cert replace \
    --profile-id <id> \
    --cert <path> --key <path>
```

The command selects the backend in `auto` mode, so it refuses a Supermicro BMC
with `ErrAutoCertCGIGated`.

### Rotate all certs on a node

There is no procedure for this. Restarting platformd does **not** renew
near-expiry webservice or BMC certificates: boot reuses every such certificate
the CA already holds, and reissues a BMC certificate only when it is unreadable
or does not match the configured issuer and identity
([Where the renewal job runs](#where-the-renewal-job-runs)). Otherwise boot
issues a certificate only where none exists.

The exception is the daemon's own TLS server identity. At every start
`provisionDaemonIdentity` (`pkg/daemon/commands/provision_identity.go`)
reuses the held certificate only while `daemonServerCertCurrent`
finds it outside the 30-day `renewalThreshold`
(`pkg/daemon/commands/serve.go`), still covering the required SANs and
chaining to the CA; otherwise `daemonServerIdentity`
issues a new one into the other slot and retires the old slot
(`TestProvisionDaemonIdentity_RenewsNearExpiryIntoTheOtherSlot`,
`pkg/daemon/commands/provision_identity_test.go`). A restart inside that
window therefore renews the daemon TLS certificate.

## Troubleshooting

### `ErrAutoCertCGIGated` on Supermicro BMC

The BMC was detected as Supermicro, so `auto` mode resolved to the SMC-CGI
backend, which `auto` does not use by default (`bmc.Config.AllowCGIFallback` is
false).

Pin the backend in platformd's `bmc:` block:

- `backend: redfish` where the BMC's Redfish CertificateService works, or
- `backend: smc-cgi` for the CGI path. Validate the board and firmware first with
  the [X10 validation procedure](x10-smc-cgi-validation.md).

### `ErrRotationReverted` / `ErrRotationCatastrophic` in logs

Password rotation (different codepath from cert rotation; see
`pkg/bmc/rotation.go`) failed. `Reverted` = rollback succeeded,
store reflects prior password. `Catastrophic` = rollback failed,
store reflects attempted new password, BMC state ambiguous.
Operator intervention required for catastrophic case.

### `cert-renewal sweep: N failed` in job history

Inspect the JSON payload for per-target errors. Common causes:

- ACME rate limit hit -- the next daily sweep retries
- BMC unreachable -- network issue; next tick will retry
- Local CA unavailable (webservice and daemon targets) -- platform CA service
  not ready; check `platformctl ca info`

### Renewal job exists but never fires

On a remote-backed node the job never exists: look for
`certificate renewal NOT scheduled` in the boot log. On an embedded node:

- Check that `NodeAffinity` matches the node's current ID
  (hostname change after boot would leave an orphaned job)
- Verify the node is reachable by the scheduler (not a leader gap
  -- node-affine jobs bypass the leader check)

### Every target is `skipped`

Working as intended: no managed certificate is inside the threshold, and no
target reported itself due for another reason. The DEBUG line
`cert-renewal: not due` names each one.

## Under the hood

Code paths:

| Step | File |
|---|---|
| Initial issuance (webservice) | `pkg/app/app.go:issueWebServiceCertificate` |
| Initial issuance (BMC) | `pkg/app/bmc_cert.go:issueBMCCertificateCore` |
| Target registration | `pkg/app/cert_targets.go:CertTargetRegistry.Replace` |
| Scheduler handler | `pkg/app/cert_renewal_handler.go:buildCertRenewalHandler` |
| Per-target evaluation | `pkg/app/cert_renewal_handler.go:evaluateAndReissue` |
| BMC deploy | `pkg/bmc/auto_cert.go:AutoCertManager.ReplaceWebCertificate` |
| DNS-01 challenge | go-xkms ACME (pkg/acme, via go-quicbaas SDK) |
| DNS-01 closures (BMC) | `pkg/app/bmc_cert.go:buildBMCACMERequest` (inline setup/cleanup) |
| Scheduler engine | `go-quicbaas/pkg/scheduler/scheduler.go` |

## Related docs

- [BMC TLS architecture](../architecture/bmc-tls.md), including "Cluster scheduling"
- [BMC engineering](../bmc/engineering.md) §3: the `bmc:` YAML schema
- [BMC administration](../bmc/user.md)
- [X10 CGI certificate validation](x10-smc-cgi-validation.md)
