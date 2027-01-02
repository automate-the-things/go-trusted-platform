# Platform Daemon — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> Running and operating the platform daemon. Internals are in
> [engineering.md](engineering.md).

---

## What this is

`platformd` is the platform. One binary serves every kind of node: its
configuration decides which subsystems it runs. It serves every capability it
runs over six transports at once.

`gatewayd` does the same for the **edge** role, and has its own feature
folder ([`docs/gateway/`](../gateway/)).

---

## The binaries, and which ones you run

| Binary | You run it |
|---|---|
| `platformd` | As a service. This is the platform. |
| `gatewayd` | As a service, on edge nodes. |
| `deploy-agent` | As a service, on a host that receives remote deployments ([guide](../bootstrap/remote-deploy.md)). |
| `platformctl` | Interactively. A build with the desktop GUI opens it when run with no arguments. |
| `deployer-pin` | Interactively, to pin the SSH host key of a machine. |
| `pxeboot` | As a container, for network boot. |
| `platform-initrd` | **Never directly.** Dracut calls it during early boot. |

---

## First contact

```bash
platformctl status                 # the daemon and its services
platformctl health                 # overall health; --detailed lists every component
platformctl version                # client and server version
platformctl service list           # one line per service
platformctl --output json status
```

`platformctl status` is the verb for the state of the daemon; there is no
`daemon` command group.

Then find out what is actually serving:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  https://platform.example.com/api/v1/platform/protocols
```

**`/protocols` answers "is QUIC even on".** It is the fastest way to explain why
a client cannot connect on a transport you assumed was running.

**Every `/api/v1/platform/` route needs a credential.** The probes at `/health`,
`/health/live` and `/health/ready` do not.
The examples on this page send a bearer token from `$TOKEN`. A daemon that runs
without webservices accepts only connections with a client certificate: use
`--cert client.pem --key client-key.pem --cacert ca.pem` there.

---

## Transports

```bash
platformctl --transport unix status       # gRPC over a Unix socket
platformctl --transport rest status
platformctl --transport quic status
```

`--transport embedded` hosts platformd inside `platformctl` itself, with the
node's own configuration and the calling user's credentials, and opens no
network listener — run it as root on the node ([cli.md](cli.md) §2.3).

Precedence for every setting is **flag > environment > config file > default**,
so `PLATFORMCTL_TRANSPORT=quic` sets it for a shell and `--transport rest`
overrides it for one command.

`--server` implies a remote context — it changes more than the address. Use
`--server-name` when the certificate's name differs from the address you dial.

---

## Managing services

```bash
platformctl service list
platformctl service status dns

curl -s -H "Authorization: Bearer $TOKEN" https://platform.example.com/api/v1/platform/services
curl -s -H "Authorization: Bearer $TOKEN" https://platform.example.com/api/v1/platform/services/dns
```

Every REST route under `/api/v1/platform` needs a token whose user holds the role
`admin`.

**Services are listed, not started or stopped.** `tpm`, `sdn`, `compute`,
`dns`, `acme`, `webservice` and `attestation` are built once by
`platformd serve` and live as long as the process, so the daemon offers no
start, stop or restart. Restart the daemon instead:
`systemctl restart platformd`. `service list` and `service status` report what
is actually running, read from the subsystem itself. The reasons per service are in
[api.md](api.md) §2.

**The routes of a capability that is off answer 503, not 404.** 503 means "this
capability exists and is not running": check the configuration first.

---

## Changing configuration without locking yourself out

A bad configuration change can cost you access to the node, because the
configuration programs the network and the attestation policy. Take these steps
in order. Snapshots, rollback and `validate` exist on REST only.

```bash
API=https://platform.example.com/api/v1/platform
AUTH="Authorization: Bearer $TOKEN"

# 1. Take a snapshot
curl -s -X POST -H "$AUTH" $API/config/snapshots -d '{"reason": "before dns change"}'

# 2. Check that the new file parses
curl -s -X POST -H "$AUTH" $API/config/validate --data-binary @new-config.yaml

# 3. Install the file at the path platformd reads, then reload it
curl -s -X POST -H "$AUTH" $API/config/reload

# 4. If it went wrong
curl -s         -H "$AUTH" $API/config/snapshots
curl -s -X POST -H "$AUTH" $API/config/snapshots/<id>/rollback
```

- **`validate` checks only that the body is YAML with at least one top-level
  key.** It does not check key names or values, and it changes nothing.
- **`reload` reads the daemon's own configuration file**, not the body you
  validated. It takes a snapshot first and returns its ID as
  `pre_reload_snapshot`.
- **`rollback` restores the content the configuration file had** when the
  snapshot was taken, in the file's own format, and reads it again. For the
  snapshot of a `reload` that is the content before the new file was installed.
  Defaults, flags and environment values are not written to the file. A change
  made with `persist` off is not part of the file, so a rollback does not bring
  it back. It returns the ID of a snapshot of the configuration that ran before
  the rollback, so a rollback can be undone. An edit of the file that was not
  loaded is not in that snapshot; it is in the saved copy described below.
- **`rollback` restores only the file `platformd` reads.** A snapshot of another
  configuration file is refused, and the error names both files.
- **`rollback` is refused when the content of the running configuration is not
  known**, because it could not be undone.
- **A setting that the restored file does not have stops applying**, also when a
  later reload had introduced it. A setting that was in the file when
  `platformd` started, and that you remove, is empty until the next restart
  applies its default.
- **`rollback` checks the content before it changes anything.** Content that does
  not parse, or has a value of the wrong type, is refused and the configuration
  file stays as it is. Unknown and missing required keys are checked only when
  `platformd` starts.
- **`rollback` keeps the owner, group, permissions and access ACL** of the
  configuration file, and so does `platformctl config set --persist`.
- **An edit made while `rollback` or `config set --persist` writes the file is not
  lost.** The command is done, and returns an error that names the file the edit is in:
  `<file>.rolled-back-<time>…`, `<file>.replaced-<time>…`, or the configuration
  file itself when the edit came last. Read it, then decide which one to keep.
  A file written in place has two limits, described [below](#how-the-file-is-written).
- **`rollback` keeps the current file** as `<file>.rolled-back-<time>`, readable
  only by the owner. When that name is taken it adds `-2`, `-3` and so on, and
  never replaces an earlier copy. When it cannot save the copy, it stops with an
  error and leaves the configuration file as it is. The copy is beside the
  configuration file, or in `<platform-dir>/config-snapshots` when the file was
  written in place.
- **A snapshot and a rollback are on disk when they report success.** When a
  rollback fails only at the last step, making the replaced file durable, the
  file already has the restored content and the old configuration still runs.
  Read the file, then `reload`.
- **The heartbeat keeps the settings it started with.** Restart `platformd` after
  a change to the `heartbeat` section.
- **A snapshot taken before snapshots recorded the file's content cannot be
  rolled back to.** The rollback is refused with an error that says so. Read
  the snapshot and change the file by hand.
- A listener reads its address when it starts. Restart `platformd` after a change
  to a bind host or port.

### How the file is written

`rollback` and `config set --persist` have two ways to write the configuration
file. They choose by themselves.

| | Exchange | In place |
|---|---|---|
| Used | On Linux and macOS, whenever it is possible | When the file alone is mounted into a container, the system or the file system cannot exchange two files, no file can be made beside it, or its owner, permissions or ACL cannot be given to a new file |
| How | The new file is made beside the old one and takes its place in one step | The old content is saved in `<platform-dir>/config-snapshots`, then the same file is written over |
| An edit made meanwhile | Always kept | Kept, except one made in the instant before the write, which is lost without a message, and one made during the write, of which a part can stay |
| A crash leaves | The old file or the new one, whole | The old content, the new one, or a mix of both. The saved copy is complete |

To get the exchange in a container, mount the directory of the configuration file
instead of the file alone. If you mount the file alone, keep the platform
directory on a volume that outlives the container, because the saved copy is
there.

**After a crash during a write in place, start `platformd` again.** It puts a
partly written file back to the content from before the write, and keeps the
partly written content as `<copy>.half-written` in
`<platform-dir>/config-snapshots`.

`platformd` finds the saved copy by its platform directory, so start it with
`--platform-dir`. When only the configuration file sets `platform-dir`:

- if the partly written file can still be read, `platformd` restores it and stops
  with an error that says so. Start it again;
- if it cannot be read, `platformd` stops with the parse error. Start it with
  `--platform-dir`, or copy the newest `<file>.rolled-back-<time>` or
  `<file>.replaced-<time>` in `<platform-dir>/config-snapshots` over the
  configuration file by hand.

When the copy could not be saved in `<platform-dir>/config-snapshots`, it is
beside the configuration file, and you put it back by hand. When there is no safe
place for it at all, the command is refused and the configuration file stays as it
is.

To change single keys, use `platformctl config set` ([cli.md](cli.md) §4.5).

Reload is also on gRPC (`ReloadConfig`), on MCP (`platform_daemon_reload_config`)
and in `platformctl config reload`. Each takes the same snapshot, but only REST
returns its ID. QUIC has no configuration operation.

---

## Logs, metrics and events

```bash
curl -s -H "$AUTH" $API/logs
curl -s -H "$AUTH" $API/logs/services
curl -s -H "$AUTH" $API/logs/stream
curl -s -H "$AUTH" $API/metrics
curl -s -H "$AUTH" $API/system
```

`StreamEvents`, `StreamLogs` and `StreamMetrics` are the gRPC streaming
equivalents.

`?level=` takes a minimum level: `DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL`
or `SECURITY`. `level=SECURITY` returns only security events, such as the
admin re-claim alert (`adminclaim.reclaim`; see
[`docs/auth/user.md`](../auth/user.md)). The console's **Platform → Logs**
page has the same filter. Expand a row to read the event's `details`.

`ListEntityTypes` and `DumpEntityType` (gRPC) enumerate and dump the stored
entity types — a debugging surface, and `DumpEntityType` streams because a dump
is unbounded.

---

## Health, liveness and readiness are three different questions

| Question | Means |
|---|---|
| **Liveness** | The process is alive. Restart it if this fails. |
| **Readiness** | It is ready to serve. Take it out of rotation if this fails, but do not restart it. |
| **Health** | The composite view. |

On REST these are `GET /health`, `/health/live` and `/health/ready`; on gRPC,
`PlatformDaemon/GetHealth`, `/Liveness` and `/Readiness`; on QUIC, `0x00`,
`0x01` and `0x02`; on MCP, `platform_health`, `platform_liveness` and
`platform_readiness`. Every transport answers them from the same functions
([`health/api.md`](../health/api.md) §4).

**Wiring a load balancer to liveness instead of readiness** sends traffic to a
node that is up and not ready. It is a common mistake and the platform gives you
the right probe.

---

## Troubleshooting

**A capability returns 503.**
It is not enabled on this node. `platformctl service list` shows what runs.

**A client cannot connect on a transport.**
`GET /api/v1/platform/protocols` — that transport may not be serving.

**A QUIC client gets a liveness response when it asked for something else.**
It sent a sub-opcode at top level. Category opcodes carry their sub-opcode in
the payload; at top level `0x01` is always liveness. See [api.md](api.md) §4.

**A QUIC log line names a different attestation operation.**
Two operations share their numbers with older names, so fetching a manifest or a
report can be logged under the old name. See [api.md](api.md) §4.

**A connection dropped with no error.**
A handler that panics still sends an internal-error response on QUIC and gRPC,
so look for the cause in the network or in a daemon restart.

**`platformd` refuses to start with a log error.**
It could not use `--log-dir`. "invalid log directory" means the value is
empty or contains a NUL byte; "failed to create log directory" or "failed to
open log file" carries the operating system's reason, usually a permission
problem or a file where a directory should be. `platformd serve` prints the
error and exits with code 1.

**`platformd` refuses to start with "failed to read the local hostname".**
No hostname is configured and the operating system could not supply one. Set
the hostname in the configuration.

**`platformd serve` refuses to start: "tokens without scope claims are authorized by the IAM policy enforcement point".**
The gRPC TCP or QUIC listener is on with neither mTLS nor platform tokens, and
quicbaas is embedded. The embedded SDK cannot answer the policy check that plain
tokens need, so every call would fail. Start with `--enable-mtls` (the shipped
units do), or, with webservices configured, set
`jwt.platform-token.enabled: true`. See
[configuration.md](configuration.md#grpc-tcp-needs-mtls-or-platform-tokens-under-embedded-quicbaas).

**Configuration changed and something broke.**
Roll back to a snapshot. Every reload takes one, so list them first.

---

## Permissions

gRPC, QUIC and MCP each **refuse an operation that has no declared scope**.
Every gRPC RPC carries a required scope: the `PlatformDaemon` observers need
`platform:read`, `UpdateConfig` and `ReloadConfig` need `platform:write`, and `Shutdown` and `DumpEntityType` need `platform:admin`.
Only the probes answer without a token: `grpc.health.v1.Health/Check` and
`PlatformDaemon/Liveness` and `/Readiness`, which an orchestrator calls before
it holds a credential.

On MCP every tool is classified. `platform_daemon_status`, `_version`,
`_list_services` and `_get_service` need `platform:read`, as on gRPC. There
are no service start, stop or restart tools.
`platform_daemon_get_config` needs `platform:read` and
`platform_daemon_reload_config` needs `platform:write`.
`platform_daemon_list_protocols` needs `platform:read`, as on QUIC. The full
picture is in [api.md](api.md) §5.

---

## Where to go next

- [cli.md](cli.md) — global flags, the command tree, the binaries
- [api.md](api.md) — the transport model and the **canonical QUIC
  category-opcode table**
- [architecture.md](architecture.md) — how one daemon serves six transports
- [`docs/gateway/`](../gateway/) — the `gatewayd` binary and the edge role
