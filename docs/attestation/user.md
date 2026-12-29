# Attestation — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> What an operator does with attestation, in the order they do it. Package names
> and internals are in [engineering.md](engineering.md).

---

## What this is

Attestation is how the platform answers "is this machine still the machine we
enrolled, running what we expect?" — with evidence from a TPM rather than with
an assertion from the machine itself.

Three things can be attested:

1. **The host.** Its measured boot, quoted by its TPM and compared with the
   baseline in its device profile.
2. **VMs on that host**, each against its own virtual TPM.
3. **Containers on that host**, measured into a platform PCR before they start.

Only the host has a verified report today. The platform measures containers but
no command or endpoint returns a verified result for one, and a request to
collect evidence from a VM or a container is refused ([cli.md](cli.md) §6).

A container or VM is only as trustworthy as the host below it, so read the
host's report first.

---

## Prerequisites

1. **A TPM, provisioned**, on every machine that is to be attested.
   `platformctl tpm status` shows its state. Without one there is nothing to
   attest with.
2. **Attestation reporting enabled on the control plane**:
   `attestation.reporting.enabled: true`. Without it, reports answer `503`. Every
   key, with its default, is in [engineering.md](engineering.md) §5.
3. **A device profile for every device.** The profile holds the PCR baseline. A
   device with no profile cannot be verified and is denied.
4. **Synchronized time.** Certificate checks and report ages depend on the clock.

---

## Checking what a node enforces

Two settings decide how a deployment behaves. Check both before you rely on it:

- **Whether evidence is collected.** `platformctl attestation reports list` on
  the control plane shows one row per device that has a report, with its verdict
  and age. A device that was never collected has no row.
- **Who may ask a node for a quote.** `platformctl attestation callers` on the
  node shows the policy it applies ([below](#who-may-ask-this-node-for-a-quote)).

The `attestation` keys outside `attestation.reporting` are read and checked when
the platform starts, but they do not change what it does.
`attestation.policy.engine` with an empty `attestation.policy.policy-dir` is
still refused at start.

---

## Attesting a container

```bash
platformctl container attest 7f3a9c21b804 --output json
```

This prints the container's record beside the nonce and the PCR list you asked
for. It does not take a quote and does not verify anything, so do not read its
output as proof. The commands that show verified results are
`platformctl attestation reports` for hosts, below. What has no command is listed
in [cli.md](cli.md) §6.

---

## Working with manifests

A host manifest is the record of what a host measured. The platform stores the
manifests that arrive at enrollment. It cannot build one: a build request
answers that the TPM session is not configured.

```bash
platformctl attestation manifests list
platformctl attestation manifests get <manifest-id>
platformctl attestation manifests delete <manifest-id>
```

Verifying a manifest is an API operation:
`POST /api/v1/attestation/manifests/verify` ([api.md](api.md) §2).

---

## Reading an attestation failure

Start with the device's report. Its fields say which check failed:

| Field | When it is false | What to do |
|---|---|---|
| `pcrs_valid` | A measurement differs from the baseline | Find out what changed on the machine. A firmware, bootloader or kernel update moves the early PCRs legitimately. Do not accept a change you cannot explain. |
| `signature_valid` | The quote was not signed by the device's attestation key | Treat it as an incident. |
| `nonce_valid` | The quote does not answer this challenge on this connection | Treat it as an incident: the quote is old, or it came from another machine. |
| `ak_certificate_verified` | The attestation key's certificate is missing or not acceptable | See [Recording a device's attestation certificate](#recording-a-devices-attestation-certificate). |

`cryptographic_failure` says which kind of failure it is:

- **`true`** — a check ran and failed. The device is denied and, when SDN manages
  its port, quarantined at the first such failure. The next passing verdict
  releases it.
- **`false`** — a check could not run, for example because the device has no
  certificate or no profile. The device is denied and never quarantined.

A field can be false because an earlier check stopped the verification, so read
the message too.

**"Merkle root mismatch"** on a manifest means that its content changed after it
was made. Treat it as an incident.

**Every report answers 503.** Attestation reporting is not enabled on this node.

---

## The two PCRs

Linux IMA measures files as the kernel opens them, into **PCR 10**. The platform
measures containers into **PCR 14**. A change in PCR 10 is about files on the
host; a change in PCR 14 is about containers.

---

## Reading a device's attestation report

The control plane's collector dials every enrolled device on a schedule
(`attestation.reporting.interval`, 15 minutes by default), verifies the quote
it gets back, and serves the **cached** verdict. Read it from a shell on the
control plane (Unix socket as root) or with a context that carries the admin
role:

```bash
platformctl attestation reports list          # the fleet, one row per device
platformctl attestation reports get <device-id>   # one device's full report
```

Both verbs sit on `GET /api/v1/attestation/reports[/{device_id}]` and the
matching gRPC/Unix and MCP routes ([api.md](api.md) §5.3); `-o json` prints
the wire shape unchanged.

Read four things together, never one alone — the table prints them on one
line for exactly that reason (`Verdict: verified (fresh, age 42s)`):

- **`verified`** — the verdict, with `signature_valid`, `nonce_valid`,
  `pcrs_valid` and `ak_certificate_verified` saying which check failed, and
  `cryptographic_failure` saying whether a check ran and failed (the only kind
  that quarantines; the table says `failed`) or could not run (`not verified`).
- **`fresh` and `age_seconds`** — how old the evidence is. A report past its
  TTL (`attestation.reporting.ttl`, twice the interval by default) is kept and
  served as `stale`; expiry means the evidence is old, not that the device has
  none.
- **`pcr_baseline_source`** — `signed` or `tofu`. A TOFU pass is a weaker
  claim than a signed-baseline pass and must not be read the same way. A
  baseline is taken from the first quote that passes every other check.
- **`time_synced`** — whether that node can place itself in time. A verified
  quote from a node whose clock is wrong is still a weaker statement than the
  same quote from a node whose clock is right: the node's own certificate
  windows, DANE signature windows and token checks all run on its clock. The
  table prints `synced`, `UNSYNCED` or `unknown`, and `unknown` means the
  collector could not read the state — it is not a claim about the clock. In
  JSON the field is absent in that case. An `UNSYNCED` node is a
  time-synchronization problem, not an attestation one; see
  [`docs/ntp/user.md`](../ntp/user.md).

`reports get` on a device the collector has **never collected** prints no
report and exits non-zero saying so (the API answers `404`). That is not a
failed attestation — check the device has a dialable address (a platform DNS
record or an authenticated heartbeat) and that the node admits this control
plane (next section).

To refresh out of cycle:

```bash
platformctl attestation reports refresh <device-id>   # prints "Enqueued: yes"
platformctl attestation reports get <device-id>       # then read the new age
```

The refresh enqueues collection with the collector (`POST
…/reports/{device_id}/refresh`, `202`); it does not wait for, or return, a
quote. Read the report again for the new verdict and its age. Repeated
refreshes coalesce into one collection per device, so pressing the button
twice cannot put two quote requests on one TPM.

### Watching verdicts as they arrive

```bash
platformctl attestation verdicts follow       # until Ctrl-C
```

It prints each verdict the platform records from that moment on. Earlier
verdicts are not repeated; read them with `reports`.

### Checking evidence you already hold

The control plane can also verify a quote that you bring to it. It does not ask
the device for one:

```bash
platformctl device attest-challenge <device-id> --output json
# have the device quote over the challenge's nonce, then:
platformctl device attest <device-id> \
    --evidence-file quote.json --challenge-id <challenge-id>
```

A challenge works once and expires. A failed check is a result, not a command
error, so read `verified` and not the exit code. The file format is in
[device/cli.md](../device/cli.md).

### In the web console

The console shows the same reports, with the verdict beside its age. Its pages
are described in the [web console guide](../web/user.md).

## The control plane appears in its own fleet

The control plane registers itself as a device in its own registry on every
start where `attestation.reporting.enabled` is true and its TPM is open, with
the keys and certificates from that TPM. It then appears in `platformctl device list` and in
`attestation reports list` like any node, with the same columns, verdict and age.

Find it by the hostname its IDevID certificate carries:

```bash
platformctl device list                 # the control plane is one of the rows
platformctl attestation reports get <control-plane-device-id>
```

Two things to know when reading it:

- **The collector reaches the control plane over loopback.** It does not need
  a platform DNS record or a heartbeat for itself, and the certificate it
  verifies is its own webservice certificate — the listener named by
  `attestation.reporting.collector.identity`, or the primary webservice.
- **The control plane must admit itself.** The collector goes through the same
  caller-admission policy as on any node, so the derived or configured
  `reporting-servers` identity set has to name the control plane's own
  certificate name. `platformctl attestation callers` prints the effective
  policy; if you replaced the derived list, the control plane's own name has
  to be on the replacement, or it is never collected and has no report while
  every node has one.

Bind a profile to it once, the same step every enrolled device needs, so the
verifier has a PCR baseline and the collector a `tls-server-name` if the
control plane's certificate carries a role name rather than its FQDN:

```bash
platformctl device profile assign <profile-id> --device <control-plane-device-id>
```

A node takes the control plane's identity on its certificate and does not check
its measured state.

## Recording a device's attestation certificate

A device with no `attest_cert` on its record cannot be verified. Its report says
`ak_certificate_verified: false` with `cryptographic_failure: false`: the check
could not run. The device is denied, not quarantined, and nothing changes on its
own.

The certificate must chain to the platform CA and carry
`tcg-cap-verifiedTPMRestricted` (2.23.133.11.1.3). The control plane refuses to
record a certificate without it, because the verifier would treat that
certificate as a cryptographic failure, which quarantines.

Record the certificate without re-enrolling the device:

```bash
# record what the CA holds for the device; refused unless it chains, carries
# the attribute and certifies the device's enrolled attestation key
platformctl device attest-cert record <device-id>

# the CA holds no usable certificate: let it issue a fresh one over the
# device's enrolled attestation public key
platformctl device attest-cert record <device-id> --reissue
```

A device whose record holds a certificate without the attribute fails every
quote cryptographically and is quarantined. If no
compliant certificate can be recorded yet, clear the refused one:

```bash
# when every candidate is refused, clear the stored certificate instead of
# keeping it; the next quote is then an absence (denied), not a
# cryptographic failure (quarantine)
platformctl device attest-cert record <device-id> --clear-on-refusal
```

The flag is off by default, never clears a compliant certificate, and clears
nothing on any other error. Record a compliant certificate later the usual
way.

Then either wait for the collector's next sweep or enqueue one with
`platformctl attestation reports refresh <device-id>`, and read the report
again with `platformctl attestation reports get <device-id>`:
`ak_certificate_verified` turns true and, with a good quote, the verdict
passes. The record itself is audited as `device_attest_cert_recorded`
(or `device_attest_cert_refused`, with the reason, or
`device_attest_cert_cleared`, with the refusal that caused the clear) in the
attestation event log; it is never a verdict, so it never quarantines or
releases a device by itself. After a clear, the collector's next sweep
reports the device as having no certificate (denied) instead of a
cryptographic failure. Full semantics and the transport surface:
[device/api.md §4.5](../device/api.md#45-recording-the-attestation-certificate-without-re-enrolling).

## Naming the certificate the collector verifies

The collector verifies each node's webservice certificate against the
device's own FQDN (`<hostname>.<internal zone>`). When a node's certificate
carries a **role** name instead, such as `compute.example.internal`, the names do
not match and the TLS connection fails. A device with neither a hostname nor a
name in its profile is not dialled at all:

```
device has no hostname and its profile sets no tls-server-name; there is no name to verify the node's certificate against
```

Put the name the nodes serve on the device **profile**, and make sure the profile
is found from the device. The profile **bound** to the device's EK identity comes
first, then a profile whose **match rules** cover the device's serial and model.
With neither, there is no server name and no PCR baseline. Bind each device to its
profile when the profile has no match rules.
From the control plane over the Unix socket:

```bash
# find the profile and device ids
platformctl --transport unix --server /run/platformd.sock device profile list
platformctl --transport unix --server /run/platformd.sock device list

# bind each enrolled device to its profile: the control plane derives the EK
# serial from the device's stored EK certificate and prestages it
platformctl --transport unix --server /run/platformd.sock \
    device profile assign <compute-profile-id> --device <compute-device-id>
platformctl --transport unix --server /run/platformd.sock \
    device profile assign <gateway-profile-id> --device <gateway-device-id>

platformctl --transport unix --server /run/platformd.sock \
    device profile update <compute-profile-id> \
    --tls-server-name compute.example.internal

platformctl --transport unix --server /run/platformd.sock \
    device profile update <gateway-profile-id> \
    --tls-server-name gw.example.internal

# confirm: EK Serial / Assigned = true and the TLS Server Name row
# (ek_serial, assigned, tls_server_name in --output json)
platformctl --transport unix --server /run/platformd.sock device profile get <compute-profile-id>
```

A device whose record carries no EK certificate cannot be bound this way; give
`assign` an explicit `--ek-serial` or `--mac` instead. The `--tls-server-name`
flag also exists on `device profile create`. The setting is per profile,
applies at the next collection, and survives later profile edits that do not
name it — the server keeps the stored value when an update omits it. Leave it
unset for profiles whose nodes are issued their own device name. The
collector's log names the failure when resolution still finds nothing:
`no device profile is bound to or matches this device`.

## Who may ask this node for a quote

A TPM quote is expensive and its PCR values are a description of the machine, so
the two routes that produce one (`POST /api/v1/attestation/host` and
`/attestation/quote`) admit exactly two kinds of caller: an operator with the
admin role, or a machine whose client certificate chains to this node's
configured anchors and whose name the node's **caller policy** accepts.

The policy is `attestation.reporting.callers` in the node's config:

```yaml
attestation:
  reporting:
    callers:
      strategy: reporting-servers        # default; or any-attested, allowlist
      # reporting-servers:               # replaces the derived default
      #   - cp.example.internal
      # allowlist:                       # for strategy: allowlist
      #   - reporting-01.example.internal
      # ca-file: /etc/trusted-platform/heartbeat/cp-ca.pem
```

With nothing set, the node admits the control plane it enrolled against (the
host of `acme.client.directory`) and trusts the CA in `heartbeat.ca-file`, or
failing that the platform anchor — the root that issued its IDevID, reported as
anchor source `platform-anchor`. A CA file that is named but cannot be read, or
that holds no CA certificate, is not skipped: the node then admits no machine,
and only operators can ask for a quote. Check what is actually enforced
on the node:

```bash
platformctl attestation callers          # GET /api/v1/attestation/callers
```

which reports the strategy, the effective identity list and where it came
from, the anchor source, and `admits_nobody` — true whenever the compiled
policy cannot admit any caller (no anchors, an empty or unparseable list, or
`any-attested` on a node with no attested-peer evidence). Every admission and
every refusal is in the attestation event log as `caller_admitted` or
`caller_refused`; a refusal whose `security_relevant` metadata is `true` means a
peer proved its identity and was refused on its measured state.

## Where to go next

- [cli.md](cli.md) — what the CLI can and cannot do
- [api.md](api.md) — every capability on every transport, including the gaps
- [architecture.md](architecture.md) — how host, VM and container attestation compose
- [TPM](../tpm/user.md), [virtual TPM](../vtpm/user.md) and [IMA](../ima/user.md) guides
