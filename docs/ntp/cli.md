# Time Synchronization — CLI

> **Status: NORMATIVE** · Scope: `platformctl ntp` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Command group

```
platformctl ntp             Time synchronization status and control
platformctl ntp status      Show the node's clock synchronization state
platformctl ntp sources     List configured time sources
platformctl ntp step        Force an immediate clock correction (operator recovery)
```

Three verbs. **None takes a positional argument, and none defines a local
flag.** Everything is driven by the `platformctl` persistent flags.

The group is built by `ntp.NewCommand` in `pkg/cli/commands/ntp/ntp.go` and
registered on the `platformctl` root in `pkg/cli/commands/root.go`.

### Global flags

Precedence is **flag > environment > config file > built-in default**.

| Flag | Short | Type | Default | Environment | Meaning | Example |
|---|---|---|---|---|---|---|
| `--config` | `-c` | string | platform default config path | `PLATFORMCTL_CONFIG` | Config file | `-c ./platformctl.yaml` |
| `--context` | | string | current-context | `PLATFORMCTL_CONTEXT` | Named context to use | `--context lab` |
| `--transport` | | string | from context | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` | `--transport grpc` |
| `--server` | | string | from context | `PLATFORMCTL_SERVER` | Server address; implies a remote context | `--server platform.example.com` |
| `--server-name` | | string | | `PLATFORMCTL_SERVER_NAME` | TLS SNI / certificate verification hostname | `--server-name platform.example.com` |
| `--output` | `-o` | string | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` | `-o json` |
| `--verbose` | `-v` | bool | `false` | | Verbose output | `-v` |
| `--no-color` | | bool | `false` | `NO_COLOR` | Disable coloured output | `--no-color` |

**Correction to the in-code help text.** The package comment on
`pkg/cli/commands/ntp/ntp.go` says *"the global `--protocol` flag selects REST,
gRPC, QUIC, MCP, or the Unix socket"*, and `newNTPClient` refers to
`--protocol/--endpoint`. **Neither flag exists.** The transport selector is
`--transport` and the address is `--server`. The behaviour described is correct;
the flag names in the comment are not.

**Which verbs work without a server.** All three are client verbs — they go
through `cli.NewBaseCommand` and need a reachable `platformd`.
`--transport embedded` runs the services in-process and is the only way to use
them with no daemon listening. The embedded host carries the same
`NTPService` the daemon registers on gRPC ([api.md](api.md) §1), so all three
verbs work over `--transport embedded`.

**Timeout.** Every verb applies a fixed 30-second context deadline
(`defaultCLITimeout`). It is not configurable.

---

## 2. `platformctl ntp status`

Show the node's clock synchronization state: synced flag, stratum, leap status,
current offset, root dispersion, last sync time, mode, and how many configured
sources are reachable.

No flags, no arguments.

```bash
platformctl ntp status
platformctl ntp status -o json
```

Table output (`FIELD` / `VALUE`):

```
FIELD                 VALUE
synced                true
stratum               3
leap status           Normal
offset (s)            0.000114237
root dispersion (s)   0.001204811
root delay (s)        0.004327118
last sync             2030-01-15T09:12:40Z
mode                  both
reference             192.0.2.10
sources               2/3 reachable
anomaly               false
```

Four rendering details that matter when reading the output:

- **`reference` is an IP address, not the configured name.** The platform runs
  `chronyc` with `-n`. It is empty while the node has no reference.
- **`last sync` prints `never`** when the timestamp is zero or negative. An
  unsynchronized node is unambiguous rather than showing an epoch date.
- **`anomaly reason` is only printed when non-empty.** Its absence means no
  anomaly, not a truncated table.
- **`nts name unreachable` and `nts name unresolvable` appear once per
  advertised NTS-KE name clients cannot usefully dial**. The first
  names the name, the address and the allow list that refuses it; the second
  names the name and the resolver's own error. Both are serving-side
  misconfigurations, so `synced` above can be `true` beside either. Their
  absence means there is no finding.

Offsets are rendered with nine decimal places (nanosecond resolution).

With `-o json` or `-o yaml` the raw `platform.v1.NTPStatus` message is printed
instead of the table. JSON keys are the proto field names in snake case, and a
field with a zero value is left out: an unsynchronized node has no `synced` key.
YAML differs in both points: a key is the field name in lower case without
underscores (`leapstatus`, `offsetseconds`), and a zero value is printed, so an
unsynchronized node shows `synced: false`.

---

## 3. `platformctl ntp sources`

List every configured time source with its selection state, stratum, poll
interval, reachability register, last receive time, and measured offset.

No flags, no arguments.

```bash
platformctl ntp sources
platformctl ntp sources -o json
```

Table columns: `ADDRESS`, `MODE`, `STATE`, `STRATUM`, `POLL`, `REACH`,
`LAST RX`, `OFFSET`.

```
ADDRESS             MODE    STATE        STRATUM  POLL  REACH  LAST RX  OFFSET
192.0.2.10          server  selected     2        64s   255    21s      0.000114237
192.0.2.11          server  combined     2        64s   255    34s      0.000208441
192.0.2.12          server  unreachable  0        64s   0      0s       0.000000000
```

Reading it:

- **`ADDRESS` is an IP address, not the configured name.** The platform reads
  chronyd through `chronyc -c -n`, and `-n` turns name display off. A `pool`
  source shows one line for each address chronyd uses.
- **`STATE`** is chronyd's verdict, expanded from its single-character column:
  `selected` (`*`), `combined` (`+`), `excluded` (`-`), `unreachable` (`?`),
  `falseticker` (`x`), `jittery` (`~`), `unknown` for anything chrony adds
  later.
- **`REACH` is an 8-bit shift register, printed in decimal.** `255` means the
  last eight polls all succeeded; `0` means nothing has been heard from that
  source. Anything in between is a partially reachable source. Each poll shifts
  the register left and records its result in the lowest bit, so `254` means
  the most recent poll failed and `127` means the oldest of the eight did.
- **`POLL` is already in seconds.** chrony reports it as a log2 exponent; the
  control-socket parser in `pkg/ntp` decodes it before it reaches the wire,
  and the CLI prints the value with an `s` suffix. `LAST RX` is likewise
  seconds.
- **`falseticker` is the interesting state**: chronyd believes that source
  disagrees with the majority. On a platform where time is a trust primitive,
  a falseticker is worth investigating, not ignoring.

---

## 4. `platformctl ntp step`

Force chronyd to step the clock immediately instead of slewing.

No flags, no arguments.

```bash
platformctl ntp step
```

Prints the post-step status, in the same table as `ntp status`.

**This is an operator recovery action, gated by the `ntp:write` scope** — the
only NTP verb that mutates anything. `status` and `sources` need `ntp:read`.

**It fails when no time source is reachable** rather than moving the clock on
stale data. That failure surfaces as a conflict (gRPC `Aborted`, HTTP 409, QUIC
`StatusAlreadyExists`) with the message
`ntp: no reachable time source (N configured)`. **It also fails when chronyd
does not control the clock** (started with `-x`, or without `CAP_SYS_TIME`):
the same conflict, with the message `ntp: chronyd refused the step: …`.

Think before running it. Stepping the clock moves every validity window on the
node at once: certificates become valid or invalid, tokens expire or un-expire,
and attestation freshness is re-evaluated against the new time. Slewing is the
normal correction path; stepping is for the case where the offset is too large
to slew out in useful time.

---

## 5. Exit codes and errors

`0` on success. Non-zero on failure, with the error wrapped by the command:

| Verb | Wrapper message |
|---|---|
| `status` | `failed to get NTP status` |
| `sources` | `failed to list NTP sources` |
| `step` | `failed to step the clock` |

An unrecognised `--output` value yields `cli.ErrInvalidOutputFormat`.

**`ntp status` exits 0 on an unsynchronized node.** The verdict is in the
`synced` field, not the exit status. Script against `-o json`:

```bash
test "$(platformctl ntp status -o json | jq -r .synced)" = "true"
```

`--output json` is the form to parse; the `table` renderer is for humans and its
columns are not a stable interface.

---

## 6. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Render or apply `chrony.conf` | Not exposed anywhere. Happens at bring-up (`App.StartNTP`); change the `ntp:` section and restart platformd |
| Run the startup gate on demand | Not exposed. Bring-up only |
| Write the system clock back to the RTC | Not exposed. Set `ntp.rtc.write-back` and let the gate do it |
| Read the cached last status without polling | Embedded Go only (`Service.LastStatus()`) |
| Add, remove or disable a time source at runtime | Not exposed, by design — [architecture.md](architecture.md) §2 |
