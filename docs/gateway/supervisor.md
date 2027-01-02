# Gateway services supervisor model

> **Status: REFERENCE** · Scope: `pkg/sdn/gateway/process/`, `pkg/sdn/gateway/ipc/`, `pkg/sdn/gateway/commands/`, `cmd/gatewayd` · Last verified: 2026-12-29
> Part of the gateway feature folder: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

`gatewayd` is one build artifact that runs the network services as one OS
process per service class. Each process has its own cgroup and only the
capabilities its services need. This page describes that process model as the
code implements it. A part that is designed and not built is marked "not
implemented".

## Current state

With `process.enabled: true`, `gatewayd serve` is the supervisor. It launches
one child per process class, each child runs `gatewayd service run <process>`,
and the supervisor talks to each child over a Unix socket in the runtime
directory. The default is `process.enabled: false`: the services run inside the
`serve` process.

On a node installed from the platform image whose configuration enables the
gateway role, OpenRC supervises `gatewayd serve` itself. First boot writes the
init script (`gatewaydOpenRCScript`), which runs
`serve --config /etc/gatewayd/config.yaml` after `platformd`. `platformd` does
not start, watch or restart `gatewayd`.

Not implemented: the `gateway-supervisor` row of the
[specification](../SPEC.md) plans each process as a process-class unit under the
go-quicbaas node agent. The platform then keeps the process class definitions,
the route owner and the IPC contracts, and has no supervisor of its own.

## (a) The multi-call binary

`gatewayd` can be invoked through a link named `gatewayd-<process>`, for example
`gatewayd-bgp`. `resolveMulticall` turns that name into
`service run <process>` and passes the remaining arguments on. When the first
argument is `cleanup`, it is `service cleanup <process>`. A name that no
process class carries is refused with `ErrUnknownMulticallName` before the
configuration is read.

The supervisor starts its children with the subcommand form, not through a link.
Nothing in the platform installs the links.

## (b) One OS process per service

`Definitions` in `pkg/sdn/gateway/process` holds the eleven process classes. The
supervisor launches a process only when at least one of its services is enabled.

| Process | Services | Class | Capabilities | Address families | Memory | CPU |
|---|---|---|---|---|---|---|
| `datapath` | `firewall`, `nat`, `load-balancer`, `nat64`, `tunnels`, `fhrp`, `overlay` | kernel | `CAP_NET_ADMIN`, `CAP_NET_RAW` | Unix, IPv4, IPv6, netlink, packet | 512 MiB | 2 cores |
| `hostfw` | `hostfw` | kernel | `CAP_NET_ADMIN` | Unix, netlink | 128 MiB | 1 core |
| `rib` | `rib` | kernel | `CAP_NET_ADMIN` | Unix, netlink | 128 MiB | 1 core |
| `wireguard` | `vpn-wireguard` | kernel | `CAP_NET_ADMIN` | Unix, netlink | 128 MiB | 1 core |
| `bgp` | `transit` | parser | `CAP_NET_BIND_SERVICE` | Unix, IPv4, IPv6, netlink | 512 MiB | 1 core |
| `proxy` | `proxy` | parser | `CAP_NET_BIND_SERVICE` | Unix, IPv4, IPv6, netlink | 1 GiB | 2 cores |
| `edge` | `edge` | parser | none | Unix, IPv4, IPv6, netlink | 256 MiB | 1 core |
| `dhcp` | `dhcp` | parser | `CAP_NET_BIND_SERVICE` | Unix, IPv4, IPv6, netlink | 256 MiB | 1 core |
| `pxe` | `pxe` | parser | `CAP_NET_BIND_SERVICE` | Unix, IPv4, IPv6, netlink | 256 MiB | 1 core |
| `inspection` | `inspection` | parser | none | Unix, IPv4, IPv6, netlink | 1 GiB | 2 cores |
| `vpn` | `management-vpn` | parser | none | Unix, IPv4, IPv6 | 256 MiB | 1 core |

A **kernel** process programs the kernel and runs as user ID 0 with the
capabilities in the table. A **parser** process reads bytes from the network and
runs as the unprivileged service user (`process.user`, `gatewayd` by default).

- `nat64` is in `datapath` because `platformd` reaches the translator only on
  the `datapath` socket (`gateway.datapath-socket`).
- `tunnels` is in `datapath` because an `fhrp` group may name a tunnel interface.
- `rib` has no configuration section. It is enabled when `tunnels` or `transit`
  is.
- `datapath` opens packet sockets because `fhrp` sends gratuitous ARP.
- `datapath` and `vpn` take a section of the desired state from the supervisor
  (`ReconcilesDesired`). The other processes read their configuration file.
- `vpn` follows `wireguard`: when `wireguard` is launched again, the supervisor
  launches `vpn` again too.
- `datapath` and `vpn` each own a state directory with mode `0700`. It holds the
  virtual address inventory of `fhrp` in one and the pending peer revocations of
  the management VPN in the other.

**Hardening.** The child confines itself in `EnterHardened`, before it starts a
service:

1. `harden` sets `no_new_privs`, empties the capability bounding set, drops to
   the service user (`dropCredentials`, parser processes only) and sets exactly
   the capabilities of its class.
2. `rearmParentDeath` sets the parent-death signal again, because the kernel
   clears it on a credential change. A child whose supervisor exited in the
   meantime stops with `ErrSupervisorExited`.
3. `confineSyscalls` installs the seccomp filter on every thread.
4. `verifyThreads` reads the status of every thread and refuses to continue when
   one of them does not match.

**Seccomp.** `seccompProgram` builds the filter. A call from a foreign
architecture kills the process. A socket of an address family outside the table
fails with `EAFNOSUPPORT`, `clone3` fails with `ENOSYS`, and `clone` with a
namespace flag is denied. The filter denies `execve` and `execveat` to parser
processes; kernel processes keep them because `nat64` runs the `jool` tool.
Every call the filter does not name is allowed. To
every process it denies kernel module load, mounts, namespace changes, `ptrace`,
`bpf`, `io_uring`, the kernel keyring, kexec, reboot, swap and setting the clock.

**Configuration read.** `wireguard` reads its configuration and resolves the hub
key before `EnterHardened`, because its filter admits no IPv4 or IPv6 socket.
Every other child reads the configuration after it has dropped its privileges.

**Cgroups.** `CgroupManager` creates `<cgroup-root>/<cgroup-parent>/<process>`,
writes `memory.max` and `cpu.max`, and the child is cloned straight into the
leaf. The root is `/sys/fs/cgroup` and the parent is `gatewayd` by default. An
empty `process.cgroup-parent` turns cgroup placement off.

## (c) The supervisor

`Supervisor` in `pkg/sdn/gateway/process` launches, watches and restarts the
children. It runs in the `gatewayd serve` process.

| Constant | Value | Meaning |
|---|---|---|
| `DefaultRestartBackoff` | 500 ms | Wait before the first relaunch; it doubles on each failure |
| `DefaultRestartBackoffMax` | 30 s | Longest wait |
| `DefaultRestartBudget` | 5 | Relaunches allowed in one window |
| `DefaultRestartWindow` | 5 min | The window |
| `DefaultReadyTimeout` | 10 s | Time a child has to become ready |
| `DefaultStopTimeout` | 10 s | Time a child has to stop before it is killed |
| `DefaultWatchdogInterval` | 0 (off) | Watchdog interval |

- A child that spends more than the budget stays down with
  `ErrRestartBudgetExhausted` until its service is started again. A relaunch that
  fails also spends budget. A child that stayed up longer than the window starts
  a new history.
- A child is in one of the states `stopped`, `starting`, `running`, `backoff` or
  `exhausted` (`ProcessState`).
- A relaunched child gets the last desired state again (`restoreDesired`).
- When `wireguard` exits, the supervisor deletes the WireGuard hub interface
  (`childExitHook`), and tries again until that succeeds. A `wireguard` child
  that starts also deletes a hub left behind, before it reads its configuration.
- When `vpn` is given up, the supervisor withdraws the peers it had installed
  (`withdrawFollowerPeers`), and tries again until that succeeds or `vpn` is
  started again.
- The parent-death signal of every child is `SIGKILL`, so no child outlives its
  supervisor.

**Readiness and health.** The supervisor passes each child a `NOTIFY_SOCKET`,
`<runtime-dir>/<process>.notify`, with mode `0660`. It reads the sender from the
kernel's credentials message and drops a datagram that the child itself did not
send. `ParseNotify` accepts `READY=1`, `STATUS=`, `WATCHDOG=1`, `STOPPING=1` and
`ERRNO=`. The child sends `READY=1` once its services have started.

The answer to a `Status` call decides whether a child is up. The supervisor
repeats the call until the service is active, the child reports a start error or
`process.ready-timeout` passes; `READY=1` only makes it ask at once. A child
whose services fail to start sends no `READY=1`. It keeps its control socket open
so that the supervisor can read the start error.

**Watchdog.** `process.watchdog-interval` sets the interval for every process;
0 turns it off, and a negative value or one below 1 microsecond is refused.
`wireguard` has its own interval of 10 seconds. The child sends `WATCHDOG=1` at
half the interval. A child that misses the interval is stopped with
`ErrWatchdogMissed` and restarted as after a crash.

### Clean-up step

`gatewayd service cleanup <process>` removes what a stopped process left in the
kernel. The class table says which process has a step (`HasCleanup`).

| Process | Step |
|---|---|
| `datapath` | Deletes the virtual addresses in the inventory of `fhrp` and the ESP state in the inventory of `tunnels`. It leaves everything that no inventory names |
| `rib` | Deletes the routes and rules whose deadline has passed, and fails with `ErrDeadlineToCome` while one is still to come |
| `wireguard` | Deletes the hub interface |
| `vpn` | Has the `wireguard` process withdraw every peer. When that process is down, the step fails while the hub interface exists |

Every other process is refused with `ErrNoCleanupStep`. `hostfw` has no step
because its rules stay: a node whose host filter is down keeps filtering.

- The step confines itself with `EnterHardened` like the process it cleans up
  after, before it reads the configuration.
- It connects to the control socket of the process and refuses with
  `ErrServiceRunning` when something serves there. The socket file that a killed
  process leaves does not stop it.
- It goes on after a failure and returns every error, with one exception: the
  ESP sweep stops at its first failure, so that no tunnel sends in the clear.
- An inventory or a record that cannot be read is an error.

The supervisor does not run the step. It has its own clean-up, described above.

Known limits:

- With `process.enabled: false` the services run inside `gatewayd serve` and
  serve no control socket, so the step cannot see that they run. Do not run it
  there while `gatewayd serve` runs.
- A `wireguard` process under the supervisor admits only the `vpn` process that
  the supervisor registered. It refuses the `vpn` step, which then fails.

The `process:` keys and their defaults are in [user.md](user.md).

## (d) The zebra-role process

The `rib` process (`pkg/sdn/gateway/rib`) owns the kernel routes and rules that
other gateway processes produce. A producer hands its routes over with
`RouteService`, and `rib` writes them. It parses nothing from the network.

| Producer | Process | Kernel protocol number | Administrative distance |
|---|---|---|---|
| `tunnels` | `datapath` | 240 | 1 |
| `bgp` | `bgp` | 241 | 20 for a route of an external peer, 200 for one of an internal peer |

- For each table and prefix `rib` installs the route with the lowest distance.
  The distance is the metric of the kernel route. When that route is withdrawn,
  `rib` installs the next one.
- When `rib` starts, it adopts the kernel routes and rules that carry a
  producer's protocol number. It removes those of a producer that the
  configuration does not enable.
- `rib` never replaces or deletes a route with another protocol number. When such
  a route has the same table, prefix and metric, the producer's route is not
  installed, and the answer to the producer and `ListRoutes` give the reason.
- `Register` opens the session of a producer and marks the routes `rib` holds for
  it as stale. `EndOfSync` removes the ones the producer has not sent again.
- When `rib` stops, its routes stay in the kernel.

The `tunnels` service in `datapath` sends the routes and rules of the uplinks and
tunnels to `rib` (`UplinkManager` in `pkg/sdn/tunnel`).

The BGP speaker of the `transit` service sends `rib` the best paths it learned,
for the main table (`ribProducer` in `pkg/sdn/bgp`). It advertises a learned
route only while `WatchInstalled` names it installed. While `rib` is away, what
the speaker advertised stays advertised and no newly learned route is added.

`WatchInstalled` streams to a producer which of its routes the kernel holds, and
each change, a route removed by hand or lost with its link included. `rib` does
not put such a route back; its producer sends it again. The BGP speaker does so
every 10 seconds while the route is not installed.

### Retention across `rib` failure

`rib` keeps the routes of a producer that is not in sync until a deadline. The
routes stay in the kernel, marked stale, and `rib` removes those that are still
stale when the deadline passes.

| State of the producer | Deadline |
|---|---|
| In sync: it ended its sync | None |
| Lost: its session ended without a planned stop, or `rib` started | The restart time after the loss: `gateway.bgp.graceful-restart-time` for `bgp`, 120 seconds for `tunnels` |
| Registered: it registered again and has not ended its sync | 420 seconds after the registration |

- A producer that registers in time and ends its sync keeps the routes it sent
  again. A producer that is lost while it is registered has a new restart time.
- A planned stop of a producer removes its routes at once.
- Before `rib` does anything else at a start, it counts every enabled producer
  that was in sync, or that it has no entry for, as lost at that time. An entry
  that is lost or registered keeps its deadline, so a restart of `rib` extends
  none.
- While `rib` is down, the routes stay. It removes those whose deadline has
  passed at its next start.
- When no enabled service produces routes, no `rib` process runs. If the kernel
  still holds routes or rules that `rib` marked, the supervisor process, or the
  one `gatewayd` that runs every service, removes them by the same record: at
  its start where the deadline has passed, and otherwise at the deadline. The
  restart time is then 120 seconds for `bgp` too. Where the kernel holds none, it
  does nothing and writes no record.
- The deadlines are times of the boot clock, which counts suspended time and
  does not follow the wall clock.
- `rib` writes the record to `rib-record.json` in the runtime directory on every
  change. A `gatewayd` that runs every service itself writes it in its data
  directory. A record that does not decode counts every producer as lost at that
  start. `rib` does not start when it cannot read or write the record.
- A route or rule that the kernel does not delete, and a record that is not
  written later on, are tried again every 10 seconds.

The end of the connection a producer last registered on makes the producer lost.
Where one `gatewayd` runs every service, `tunnels` tells `rib` of its planned
stop. A `tunnels` in its own process withdraws its routes and rules before it
closes its connection. The BGP speaker withdraws its routes at a planned stop in
both cases.

Not implemented: `RouteService` has no method that announces a planned stop.
When the `rib` process stops before `datapath`, the routes and rules of `tunnels`
stay in the kernel until the next start of `rib`.

## (e) BGP graceful restart per RFC 4724

The BGP speaker advertises the graceful restart capability by default
(`GracefulRestartEnabled`), with a restart time of 120 seconds
(`DefaultGracefulRestartTime`). It sets the capability in its global
configuration, on each peer and for each address family of the peer.

`rib` keeps the kernel routes of a `bgp` process that died, as section (d)
describes, until `bgp` has started again.

Not implemented: keeping them until the peers have sent their routes again. A
started speaker ends its synchronization at once, with no learned route, so `rib`
removes the routes of the earlier process and installs each again when it is
learned.

## (f) The IPC seam over the platform local transport

Each child serves gRPC on `<runtime-dir>/<process>.sock`, with mode `0660`. The
runtime directory is `/run/gatewayd` by default. The contract is
`pkg/sdn/gateway/ipc/proto/ipc.proto`.

| Service | Methods | Admitted callers |
|---|---|---|
| `ProcessControlService` | `Status`, `Snapshot`, `SetPeers` | The supervisor |
| `DatapathService` | `ApplyDesired` | The supervisor |
| `VPNPlaneService` (on the `wireguard` socket only) | `InstallVPNPeer`, `RemoveVPNPeer`, `ReconcileVPNPeers`, `RenewVPNPeer` | The supervisor and the registered `vpn` process |
| `RouteService` (on the `rib` socket only) | `Register`, `SyncRoutes`, `AddRoutes`, `WithdrawRoutes`, `EndOfSync`, `WatchInstalled` | The registered `datapath` process as `tunnels`, the registered `bgp` process as `bgp` |
| `RouteService` (on the `rib` socket only) | `ListRoutes` | The supervisor |
| `GatewayServicesService` | `LBStatus`, `ListVIPs`, `GetVIP`, `AddVIP`, `RemoveVIP`, `SetVIPBackends`, `NAT64Status`, `PerfFlows`, `PerfDatapath`, `PerfConntrack` | The supervisor, and on kernel processes the user IDs in `process.platform-uids` |
| `GatewayServicesService` (on the `bgp` socket) | `BGPStatus`, `BGPPeers`, `BGPPrefixes`, `BGPAnnounce`, `BGPWithdraw` | The supervisor and the user IDs in `process.platform-uids` |
| `GatewayServicesService` (on the supervisor's socket) | `BGPStatus`, `RoutingProcess` | The supervisor's user ID and the user IDs in `process.platform-uids` |

The supervisor serves `<runtime-dir>/supervisor.sock` itself. It runs no BGP
speaker: its `BGPStatus` answer tells the caller whether the gateway has a
`bgp:` section, whichever processes run. `RoutingProcess` returns the identity
of the bgp process that runs now: the pidfs inode of its pidfd, or zero.
That socket serves no other method to any caller, because the kernel processes
share the supervisor's user ID (`ipc.NewConfigurationServer`).

The supervisor also takes ownership of `bgp.sock` once the kernel confirms
that the launched process listens on it, so another process of the parsers'
account cannot stand in for the bgp process. The client of that socket is
`ipc.DialRouting`. On every connection it reads the listener's identity from the
kernel and refuses a listener that `RoutingProcess` does not name at that
moment. After a restart the next connection therefore reaches the new process
and no earlier one. It also refuses a listener that runs under the supervisor's
user ID, so a kernel process cannot stand in either.

A kernel process could replace the name `supervisor.sock` itself, with a socket
of its own or another gateway's. The client of that socket, `ipc.DialSupervised`,
therefore accepts a listener only if the kernel reports that it bound exactly
the path the client dials and holds `CAP_SETPCAP`, which every child gives up
before it serves. The client must be able to see the supervisor's process ID.

**The path is the identity of the gateway.** The kernel keeps the name a socket
was bound to, also after the file is renamed, so the path tells two gateways
apart:

- The supervisor binds an absolute, clean path. It reads a relative
  `process.runtime-dir` from its own working directory, once, when it reads the
  configuration. It does not serve from a relative directory.
- The client makes its own path absolute before it compares, and refuses a
  listener whose bound name is not absolute.
- A socket path longer than 107 bytes is refused with `ErrSocketPathTooLong`,
  which names the path.
- A path through a symbolic link is another name and is refused. Name the
  directory in the same way on both sides.
- Two gateways in different mount namespaces can have the same path. The path
  does not tell them apart, so do not share a runtime directory's file system
  between them.

A method that the policy does not name fails with `ErrUnknownService`. A caller
the policy does not admit fails with `ErrPeerDenied`.

**Caller identity.** A server admits the supervisor and a peer process by the
process itself, not by its user ID or process number:

- The child opens a pidfd of its parent before it drops privileges
  (`OpenParentIdentity`), and checks that the parent did not change while it did
  so (`ErrParentChanged`).
- The supervisor registers the peers of each child with `SetPeers`, before the
  first `Status` call and again after every launch and exit. A call replaces the
  whole set. A malformed set is refused whole with `ErrInvalidPeers`. `Admits` in
  the process class names the peers: `vpn` for `wireguard`, `datapath` and
  `bgp` for `rib`.
- `rib` takes the producer from the identity of the connection, never from the
  request. The supervisor cannot act as a producer.
- The server binds a connection at accept to the pidfd of the caller, compared
  by its pidfs inode. It closes the connection when that process exits or its
  registration changes.
- The identity needs pidfs, which Linux 6.9 introduced. On a kernel without it
  the server refuses every connection, so no child launches.

`GatewayServicesService` is the one service that also admits by user ID, because
its caller, `platformd`, is not a child of the supervisor.

## (g) Open points

- The move of the process classes to node-agent units, described under
  [Current state](#current-state).
- The retention of the kernel routes over a restart of `bgp`, described in
  section (e).
