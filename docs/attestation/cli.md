# Attestation — CLI

> **Status: NORMATIVE** · Scope: attestation verbs in `platformctl` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

---

## 1. What `platformctl attestation` covers

`platformctl attestation` (`pkg/cli/commands/attestation/`, registered in
`pkg/cli/commands/root.go`) covers the control plane's cached device verdicts,
the live verdict feed, a node's caller-admission policy and the stored host
manifests. None of its verbs reaches a device.

| Verb | Purpose | Section |
|---|---|---|
| `attestation reports list` | every cached device report | §3.1 |
| `attestation reports get <device-id>` | one device's report | §3.2 |
| `attestation reports refresh <device-id>` | ask the collector for a new collection | §3.3 |
| `attestation callers` | the node's caller-admission policy | §3.4 |
| `attestation verdicts follow` | device verdicts as they are recorded | §3.5 |
| `attestation manifests list` | stored host manifests | §3.8 |
| `attestation manifests get <manifest-id>` | one stored manifest | §3.8 |
| `attestation manifests delete <manifest-id>` | delete one stored manifest | §3.8 |

Only `manifests list` has flags of its own. Every verb takes the global flags
of §2. §6 lists the attestation capabilities that have no verb.

---

## 2. Global flags

`platformctl` persistent flags (`pkg/cli/commands/root.go`) apply to every
verb below. Precedence is **flag > environment > config file > built-in
default**.

| Flag | Short | Type | Default | Environment |
|---|---|---|---|---|
| `--config` | `-c` | string | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | string | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | string | from context | `PLATFORMCTL_TRANSPORT` (`unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded`) |
| `--server` | | string | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | string | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | string | `table` | `PLATFORMCTL_OUTPUT` (`table`, `json`, `yaml`) |
| `--verbose` | `-v` | bool | `false` | |
| `--no-color` | | bool | `false` | `NO_COLOR` |

The verbs work over the Unix socket as root on a node (no token; the socket is
the credential) and over the other transports with a context whose token carries
the admin role (REST) or the permission of the operation ([api.md](api.md) §5).

QUIC carries `verdicts follow` and the `manifests` verbs. It does not carry
`reports` and `callers`: `--transport quic` fails with `Unimplemented`.

---

## 3. Reporting verbs

### 3.1 `platformctl attestation reports list`

Every cached device report, ordered by device id. One row per device:

```
DEVICE   SERIAL   VERDICT        FRESH   AGE      CLOCK      BASELINE   COLLECTED
9        SN-9     verified       fresh   42s      synced     signed     2026-09-05T12:00:01Z
12       SN-12    failed         stale   1h2m5s   UNSYNCED   tofu       2026-09-05T12:00:01Z
15       SN-15    not verified   fresh   42s      unknown    -          2026-09-05T12:00:01Z
```

`VERDICT` is never printed without `FRESH` and `AGE` beside it: a verified
report that is hours old says less than it appears to. The three labels are the
console's — `verified`; `failed` when a check ran and failed (`cryptographic_failure`,
the only kind that quarantines); `not verified` when a check could not run
(no AK certificate on record, for instance). `BASELINE` is the PCR baseline
the verdict rests on, `signed` or `tofu`; a TOFU pass is a weaker claim than a
signed-manifest pass and must not be read the same way. `-` means no baseline
was evaluated.

`-o json` prints `{"reports": [...], "count": n}` with each report in the
wire shape (`reporting.View`, [api.md](api.md) §5.3) unchanged; `-o yaml` the
same. An empty cache prints an informational line in table mode and
`{"reports": [], "count": 0}` otherwise.

### 3.2 `platformctl attestation reports get <device-id>`

One device's full report. `<device-id>` is the platform's numeric device id;
anything that is not a positive decimal integer is refused with
`ErrInvalidDeviceID` **before** any connection is made.

```
Device: 12
Serial: SN-12
Model: X10SDV-TLN4F
Verdict: failed (stale, age 1h2m5s)
AK certificate verified: yes
Signature valid: yes
Nonce valid: yes
PCRs valid: no
Cryptographic failure: yes
PCR baseline: tofu, captured on this collection
Device clock: UNSYNCED
Status: failed
Message: PCR 7 does not match the baseline
Attested at: 2026-09-05T12:00:00Z
Collected at: 2026-09-05T12:00:01Z
As of: 2026-09-05T12:00:43Z
```

The `Verdict` line is the only place a verdict appears, and it always carries
the freshness and age. `Attested at` is the verifier's timestamp, `Collected at`
the collector's, `As of` the instant the age was computed. `-o json|yaml` print
the wire shape unchanged, with `verified`, `fresh`, `age_seconds` and
`cryptographic_failure` present even when false or zero.

`Device clock` is that node's own clock trust state at collection, and it has
three values, never two: `synced`, `UNSYNCED`, and `unknown` when the device
did not report one. `unknown` is not an accusation — the collector could not
read the state, which says nothing about the clock. In `-o json|yaml` the
field is `time_synced` and it is **omitted entirely** in the unknown case, so
a script must test for presence rather than truthiness. The fleet table
carries the same value in a `CLOCK` column.

**Never collected is its own state.** A device the collector has never reached
has no report. The verb prints nothing on stdout in any format and exits
non-zero with `ErrNeverCollected`:

```
device 9 has never been collected: no attestation report exists yet. This is
not a negative verdict; check that the device has a dialable address (a
platform DNS record or an authenticated heartbeat) and that the node admits
this control plane (platformctl attestation callers)
```

It is never rendered as `failed` or `not verified`, and `-o json` never
fabricates a report with `verified: false`. The transports signal the state as
`404` / `NotFound`, and over MCP as `-32005`, which the Go SDK decodes to
`NotFound`. See [api.md](api.md) §5.3.

### 3.3 `platformctl attestation reports refresh <device-id>`

Enqueue an out-of-cycle collection. The command returns as soon as the
collector has accepted the request and prints only that:

```
Device: 9
Enqueued: yes
Note: collection enqueued with the collector; read the report for the verdict and its age
```

It never waits for, and never prints, a quote or a verdict. The collector
applies its own TTL, coalescing and per-device serialization, so pressing this
twice cannot put two quote requests on one TPM. Read the report again
(`reports get`) for the new verdict and its age. `-o json` prints
`{"device_id": "9", "enqueued": true, "note": "..."}`. A refresh the collector
did not accept (collector stopped, device unknown, reporting not configured on
this node) is `ErrRefreshFailed` with the server's reason.

### 3.4 `platformctl attestation callers`

The node's compiled caller-admission policy: which callers this node lets
collect its quotes through `POST /api/v1/attestation/host`.

```
Strategy: reporting-servers
Admits nobody: no
Identities: cp.example.internal
Identities source: configured:attestation.reporting.callers.reporting-servers
Identity list valid: yes
Trust anchors configured: yes
Anchor source: platform-anchor
Attested peers available: no
```

Run it on a node whose report the control plane cannot collect. `Admits nobody:
yes` is the usual reason a device is never collected: an unparseable identity
list (`Invalid entries` names the offenders), no trust anchors, or
`any-attested` on a node with no attested-peer evidence. `-o json|yaml` print
the wire shape (`calleradmission.Description`) unchanged.

`Strategy` is `reporting-servers`, `any-attested` or `allowlist`
(`attestation.reporting.callers.strategy`). `Identities source` is
`configured:attestation.reporting.callers.reporting-servers`,
`derived:acme.client.directory` (the host of the node's ACME directory URL,
used when no list is configured) or `configured` (the `allowlist` strategy).
`Anchor source` is `attestation.reporting.callers.ca-file`, `heartbeat.ca-file`
or `platform-anchor`, the first one that is available, in that order.

### 3.5 `platformctl attestation verdicts follow`

Prints every device verdict platformd records **from now on**, one per line,
until interrupted (Ctrl-C or SIGTERM end it cleanly, exit 0) or the stream
ends. It is the operator's view of the feed an overlay gateway follows; read
`reports` for the current state, since nothing recorded before the follow
started is replayed.

```
2026-10-09T12:00:00Z  device 9  serial SN-9  tenant t1  verified
2026-10-09T12:00:01Z  device 12  serial SN-12  tenant t1  failed: PCR 7 does not match the baseline
2026-10-09T12:00:02Z  device 15  serial -  tenant -  not verified: device has no attestation certificate on record
```

The labels are the reports' (§3.1): `failed` only for a cryptographic failure,
`not verified` for a check that could not run. `-o json` prints one JSON object
per verdict (a concatenated stream `jq` reads as is), `-o yaml` one YAML
document per verdict, each with `event_id`, `recorded_at`, `device_id`,
`tenant_id`, `host_id`, `serial`, `passed`, `cryptographic` and `reason`, all
present even when empty or false.

It works on **every** transport ([api.md](api.md) §5.5): gRPC and Unix stream;
REST, QUIC, MCP and embedded long-poll under the same SDK call. A caller acting
for a tenant sees only its own devices' verdicts; the platform tenant, the Unix
socket and embedded see every tenant's. A follow that falls more than 256
verdicts behind fails with `ErrFollowVerdictsFailed` (`ResourceExhausted`, or
`429` over REST) rather than skipping any — start it again and read `reports`
for what was missed.

### 3.6 Errors

Every failure is a typed error in `pkg/cli/commands/attestation/errors.go`:

| Error | When |
|---|---|
| `ErrInvalidDeviceID` | the argument is not a positive decimal integer; raised before connecting |
| `ErrNeverCollected` | `reports get` on a device with no report (`NotFound`); not a verdict |
| `ErrListReportsFailed`, `ErrGetReportFailed`, `ErrRefreshFailed`, `ErrDescribeCallersFailed` | the transport or server refused; the message carries the server's reason (admin role required, reporting not configured on this node, collector stopped, …) |
| `ErrInvalidManifestID` | the manifest id is empty, `.` or `..`, or contains `/` or `\`; raised before connecting |
| `ErrListManifestsFailed`, `ErrGetManifestFailed`, `ErrDeleteManifestFailed` | the transport or server refused; the message carries the server's reason |
| `ErrManifestEncodeFailed` | a stored manifest could not be rendered as JSON or YAML |
| `ErrFollowVerdictsFailed` | `verdicts follow` could not open the feed, or the feed broke (missed verdicts, feed closed, permission denied); an interrupt is not an error |

Nothing is printed on stdout when a verb fails, so `-o json` output is either
the wire shape or absent. `verdicts follow` is the exception by nature: the
verdicts received before a failure have already been printed.

### 3.7 Go SDK

The verbs are thin over `sdk/go/services/attestation.Client`:
`ListDeviceReports`, `GetDeviceReport`, `RefreshDeviceReport`,
`DescribeCallerPolicy`, `StreamDeviceVerdicts`, `ListManifests`, `GetManifest`
and `DeleteManifest`. `GetDeviceReport` returns `*ErrNoDeviceReport` for the
never-collected state on every transport. The
REST adapter (`sdk/go/transport/rest/attestation_reports.go`) routes the four
report and policy methods to their `/api/v1/attestation/...` paths and decodes the webservice's
bare `reporting.View` / `Description` payloads onto the pb replies; the MCP
adapter (`sdk/go/transport/mcp/attestation_reports.go`) maps the methods to the
`attestation_*` tools.

`StreamDeviceVerdicts` is one call on every transport. gRPC and Unix carry the
server stream; the REST, QUIC, MCP and embedded connections answer
`NewStream` for it with `sdk/go/transport/pollstream`, which long-polls
`PollDeviceVerdicts` with the reply's cursor and hands the verdicts to `Recv`
in order ([api.md](api.md) §5.5).

### 3.8 `platformctl attestation manifests`

These verbs read and remove the host attestation manifests a node has stored.
They never build or verify one.

`manifests list` takes three flags:

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--host-id` | string | `""` | only manifests of this host; empty lists every host |
| `--limit` | uint32 | `0` | maximum number of manifests to return; `0` is the server's default |
| `--offset` | uint32 | `0` | number of manifests to skip |

```bash
platformctl attestation manifests list
platformctl attestation manifests list --host-id host-a --limit 20
platformctl attestation manifests get m-1
platformctl attestation manifests delete m-1
```

```
ID    HOST     TIMESTAMP              VERSION   SIGNATURE           VMS   CONTAINERS
m-1   host-a   2026-11-12T10:00:00Z   1         ECDSA-P256-SHA256   2     1
```

`-o json` prints `{"manifests": [...], "count": n, "total": n}`: `count` is this
page, `total` is every matching manifest. An empty store prints an informational
line in table mode.

`manifests get <manifest-id>` prints the id, host, timestamp, version, signature
algorithm, Merkle root and the number of VM and container attestations. `-o json`
and `-o yaml` print the whole stored manifest with its proto field names.

`manifests delete <manifest-id>` prints the id and `Deleted: yes`; `-o json`
prints `{"id": "m-1", "deleted": true}`. It asks for no confirmation.

---

## 4. `platformctl container attest <container-id>`

Asks the daemon to attest one container and prints the TPM quote, its signature
and the PCR values the daemon answers, with the container's record, a nonce and
the PCR indices given. A refusal, an answer without a signed quote and evidence
the daemon did not verify are errors. The output is described in
[compute/cli.md](../compute/cli.md#container-attest).

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--nonce` | string | `""` | hex-encoded nonce; 32 random bytes when empty |
| `--pcrs` | string | `""` | comma-separated PCR indices, 0–23 |

```bash
platformctl container attest 7f3a9c21b804 --output json

platformctl container attest 7f3a9c21b804 \
    --nonce 9f86d081884c7d659a2feaa0c55ad015 \
    --pcrs 0,1,7,14
```

---

## 5. TPM primitives the attestation stack sits on

These belong to the TPM feature ([`docs/tpm/`](../tpm/)), not to attestation,
but they are what you reach for when an attestation result needs explaining:

| Verb | Why it matters here |
|---|---|
| `platformctl tpm eventlog` | The measured-boot event log behind a host manifest |
| `platformctl tpm seal` / `unseal` | PCR-bound sealing; the same PCR policy attestation checks |
| `platformctl tpm status` / `info` | Whether the TPM is present and provisioned at all |
| `platformctl tpm ek` / `srk` / `iak` / `idevid` | The key hierarchy an attestation identity is rooted in |
| `platformctl device attest-cert record` | Records the AK certificate a device's verdict is verified against ([device/cli.md](../device/cli.md)) |
| `platformctl device attest-challenge` / `device attest` | Issues a single-use challenge, then verifies quote evidence you supply against the device ([device/cli.md](../device/cli.md)). Neither asks the device for a quote |

`platformctl tpm extend` is registered but always fails: it extends no PCR.

When a device's verdict fails to verify, the ordering to work through is:
`attestation reports get` (which check failed, and was it cryptographic),
`attestation callers` on the node (does it admit this control plane), then on
the node `tpm status` (is there a TPM) and `tpm eventlog` (what did it
measure), then `attestation reports refresh` and read again.

---

## 6. What has no CLI

| Capability | Reachable via |
|---|---|
| Build / verify manifests | REST, gRPC, QUIC, MCP, SDK. The build is refused on every transport ([api.md](api.md) §2) |
| Get / verify a quote | REST, gRPC, QUIC, MCP, SDK. Getting one is over TLS only; the quote is bound to the connection ([api.md](api.md) §5.1a) |
| Collect host attestation | REST, gRPC, QUIC, MCP, SDK. Over TLS only; the quote is bound to the connection ([api.md](api.md) §5.1a) |
| Collect VM or container attestation | [api.md](api.md) §2; refused on every transport |
| Attestation events | REST |

---

## 7. Tests

The unit suite in `pkg/cli/commands/attestation/` covers success and failure per
verb against a fake SDK client, with table goldens under `testdata/`.

`test/integration/attestation/` drives the four reporting operations on every
transport; the CLI adapter runs these verbs with `--output json` against a local
context on the daemon's socket (`reporting_test.go`). Each adapter maps its
transport's spelling of the two non-result states onto one typed error:
`ErrReportingUnavailable` (gRPC `FailedPrecondition`/`Unavailable`, REST 503, the
"reporting service is not configured" text on MCP and the CLI) and
`ErrReportNotCollected` (gRPC `NotFound`, REST 404, MCP `-32005`, the
never-collected text on the CLI). The suite checks:

- `callers` always answers, and never describes a policy with no strategy, no
  trust anchor or an unparseable list as admitting anyone;
- on a node without reporting, `reports get` and `reports refresh` report
  unavailable like `reports list` does, and `get` is never read as never
  collected;
- on a node with reporting, `count` matches the rows, every row carries an age,
  `get` of an unknown device is never collected, and `refresh` echoes the
  device, enqueued, with a note and no verdict;
- every transport describes the same caller policy and the same reporting state
  (`TestAttestationReporting_TransportsAgree`).
