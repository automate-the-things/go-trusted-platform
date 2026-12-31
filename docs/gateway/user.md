# Edge Gateway — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
> What an operator does with a gateway node, in the order they do it. Internals
> are in [engineering.md](engineering.md).

---

## What this is

A gateway is where the platform meets networks it does not control — a WAN
uplink, an IoT segment, a BGP peer, a client arriving over HTTPS. It runs its
own binary, `gatewayd`, on its own node role, deliberately separate from the
control plane so that untrusted termination is not sharing a process with the
Raft cluster.

A gateway is configured as a set of **service sections** that are independently
switched on:

`overlay`, `edge`, `transit`, `bgp`, `anycast`, `firewall`, `dhcp`, `pxe`,
`load-balancer`, `nat`, `nat64`, `tunnels`, `fhrp`, `hostfw`, `proxy`,
`inspection`, `management_vpn`

Note the spelling: **`load-balancer` has a hyphen and `management_vpn` has an
underscore**. The other names are single words. `proxy:` is a top-level section;
the others are keys under `gateway:`. A misspelled key under `gateway:` is
ignored without an error, so its service does not start.

The most distinctive part is the **trusted reverse proxy**: it does not just
terminate TLS and forward. It runs a chain of checks — client certificate,
broker token, and optionally *machine attestation* — and consults the SDN zone
matrix, so a route's reachability follows network zoning rather than being
configured twice and drifting.

---

## Ignore `mode`

You will find `platformctl sdn gateway mode set --modes ...`, a
`SetGatewayMode` RPC, and a `gateway_mode_set` MCP tool. They drive a deprecated
three-value bitmask that can express only `overlay`, `edge` and `transit`. It
is kept for compatibility. Asked of `platformd`, it
answers "not configured", as `gateway status` and the `gateway bgp` verbs do:
those read a gateway in the daemon's own process, and the control plane runs
none.

Configure a gateway by its service sections. To see what a gateway is doing,
use `platformctl sdn gateway snapshot`.

---

## Prerequisites

1. **A gateway node** running `gatewayd`, with a node identity the control plane
   recognises. A node installed from a gateway-role template (`gateway.enabled:
   true`) gets `gatewayd` from the installer and first boot:
   `/usr/sbin/gatewayd`, the OpenRC service `/etc/init.d/gatewayd` enabled in the
   default runlevel, and `/etc/gatewayd/config.yaml` projected from the `gateway:`,
   `sdn:`, `trust:`, `proxy:`, `control-plane:`, `secret-store:` and
   `platform-ca-file:` keys of the platform config. First boot does not project
   `process:` or `metrics:`; add those to gatewayd's own file.

   The platform does **not** issue the reporter's client certificate, key and CA
   bundle. While one of the files that the `control-plane:` section names is
   missing, first boot writes the section with `enabled: false` and logs a
   warning. Deliver the files, set `control-plane.enabled: true` in
   `/etc/gatewayd/config.yaml` and restart `gatewayd`.
2. **A control plane to fetch configuration from.** A gateway does not author
   its own desired configuration; it reports state up and pulls configuration
   down.
3. **Zones defined** ([`docs/sdn/`](../sdn/)). IPAM pools and proxy routes are
   both checked against them.

`gatewayd` cannot run the management VPN: an enabled `management_vpn:` section
stops the start, because the daemon supplies no VPN runtime. Reach management
endpoints over a management network, not from a data zone.

---

## Configuring the daemon

`gatewayd serve --config /etc/gatewayd/config.yaml` reads these top-level keys:

| Key | Holds |
|---|---|
| `gateway:` | The gateway's `id` and `enabled`, and the service sections above. `id` is required when `enabled` is true |
| `proxy:` | The trusted reverse proxy |
| `trust:` | How the proxy verifies its peers |
| `sdn:` | The OVS bridge and the environment number |
| `control-plane:` | Telemetry and configuration exchange with the control plane, and the node identity |
| `secret-store:` | Where [keys and passwords](#keys-and-passwords-where-they-come-from) come from |
| `platform-ca-file` | The platform CA bundle |
| `metrics:` | The [Prometheus endpoint](#checking-a-gateway) |
| `process:` | [Separate processes](#running-services-in-separate-processes-process) for the services |
| `data-dir` | The directory for the gateway's own state |

An unknown key in `proxy:` or `sdn:` fails the load. In the other sections an
unknown key is ignored without an error, so check the spelling there.

```yaml
# The OVS datapath runtime for the services that program the bridge.
# gatewayd verifies the bridge exists; it does not create it —
# datapath bring-up belongs to the installer or to platformd on a
# gateway-role node.
sdn:
  enabled: true
  ovs:
    socket: /var/run/openvswitch/db.sock
    bridge: br-fabric
  environment:
    id: 4                 # numbers every zone; see the note below

# Periodic telemetry to the control plane over mTLS. The client
# certificate is the gateway's platform identity.
control-plane:
  enabled: true
  base-url: https://cp.example.com:8443
  interval: 30s               # telemetry; at least 1s
  reconcile-interval: 60s     # configuration fetch; at least 1s
  cert-file: /etc/gatewayd/idevid.pem
  key-file: /etc/gatewayd/idevid-key.pem
  ca-file: /etc/gatewayd/cp-ca.pem
```

Addresses and VLANs in these examples follow
[`../architecture/reference-network.md`](../architecture/reference-network.md)
(environment block 4). `sdn.environment` must match the platformd config on the
same node: every zone's VLAN and subnet is derived from it, so gatewayd and
platformd agree on the numbering without a per-VLAN list.

NAT translates to one address, `external-ip`. `nat:` is a key under `gateway:`:

```yaml
nat:
  enabled: true
  external-ip: 198.51.100.4             # required
  internal-cidr: 10.4.6.0/24
  uplink-port: eth6                     # OVS port; defaults to the first uplink
  port-range-start: 1024
  port-range-end: 65535
  max-sessions: 65536                   # required, above 0
```

The section also accepts `uplinks` (one pool per ISP uplink) and `static` (1:1
translations). gatewayd checks their values but does not apply them, and a
section with `uplinks` and no `external-ip` fails at start. IPv6 is never
translated (the service is NAT44) and passes through the NAT gate untouched.
`gatewayd` refuses the section without `max-sessions`, without a
port range whose start is below its end, and with neither `external-ip` nor
`uplinks`.

Enabling `firewall`, `nat`, or `load-balancer` without an enabled `sdn:`
section fails startup immediately with a configuration error naming the
service — nothing starts silently inert. Firewall and NAT additionally
require `sdn.environment`: it gives every zone its VLAN, and an empty zone
matrix would enforce nothing, so it is refused rather than started. The
firewall also requires `default-policy`, either `allow` or `deny`. `overlay`
and `nat64` use the `sdn:` section too; a proxy-only gateway never touches
OVS.

`overlay` cannot be enabled together with `firewall`, `nat` or
`load-balancer`. The gateway refuses to start with that combination.

`control-plane.base-url`, `cert-file` and `key-file` are required when the
section is enabled: the client certificate is how the control plane knows which
gateway is reporting.

An enabled section reports **active** only while its backend is running.
Every section above has a backend except two that `gatewayd` does not supply
one for, so it does not start with either enabled: `management_vpn`
([../vpn/user.md](../vpn/user.md)) and `inspection`
([../gateway-inspection/](../gateway-inspection/)).

- A section whose backend cannot run stops the daemon with
  `gateway service "<name>" is enabled but cannot run: <reason>`.
- `edge` and `dhcp` need platformd, and gatewayd dials it once at startup in the
  process that runs either; a failed connection stops the start.
- A section whose runtime is missing stops the daemon with
  `service <name> enabled without injected runtime dependencies`.

When `overlay` is enabled, gatewayd admits only VTEPs backed by IPAM
fabric reservations and fresh platform attestation verdicts; revoked or failed
verdicts withdraw decap. When `proxy` is enabled, the host packet filter
(`hostfw`) admits exactly the proxy's fixed listener ports and nothing else the
daemon opens.

### Provisioning devices (`dhcp:`, `pxe:`, `edge:`)

```yaml
gateway:
  dhcp:
    enabled: true
    interface: zone405        # the segment the server answers on (UDP 67)
    zone: zone405             # the control-plane IPAM pool's zone, or:
    # pool-start: 198.18.0.50 # with pool-end: the pool whose dynamic range
    # pool-end: 198.18.0.254  # is exactly this range
    lease-duration: 1h
  pxe:
    enabled: true
    interface: zone405        # boot server binds this interface's IPv4 address
    http-port: 8069
    tftp-port: 69             # 0 is 69
    kernel-path: /var/lib/gatewayd/boot/vmlinuz
    initrd-path: /var/lib/gatewayd/boot/initramfs   # same directory as the kernel
    firmware-dir: /var/lib/gatewayd/ipxe            # holds the iPXE firmware
  edge:
    enabled: true
    listen: 0.0.0.0:7443      # onboarding listener (TCP)
    max-devices: 64           # sessions open at once; more are refused
    max-services: 1
```

- **`dhcp`** leases from the control plane's IPAM: platformd holds every
  address, so two gateways never hand out the same address. A request the
  control plane cannot confirm is NAKed and the client starts over. A section
  with neither `zone` nor both `pool-start` and `pool-end` is a configuration
  error.
- **`pxe`** serves the kernel and initrd over HTTP and TFTP on the interface's
  address only. With `dhcp` on the same interface, DHCP offers point PXE
  clients at it. `http-port` is required. The gateway never downloads the iPXE
  firmware: put it in `firmware-dir` first, because a missing file fails the
  start. An empty `firmware-dir` means the system cache directory.
- **`edge`** admits a device only when the control plane verifies its TPM
  evidence (EK, quote and IDevID) against a fresh challenge; any error refuses
  the device. The exchange is in [api.md §10a](api.md#10a-edge-onboarding-exchange).
  `listen`, `max-devices` and `max-services` are required.
  `service-discovery: true` is refused: it is not implemented. The removed
  `p2p` key fails the load, whatever its value.

The host filter opens each section's ports only in the process that runs it.

### IPv6-only clients (`nat64:`)

A `nat64:` section under `gateway:` gives an IPv6-only client zone the IPv4
internet. The gateway owns a Jool kernel instance and hands it the frames
addressed to the translation prefix; the translation itself happens in the
kernel, not in the OVS pipeline, because OpenFlow cannot rewrite between
address families.

**Installing it.** The translator is Alpine's Jool, three packages a gateway
node needs and no other node does:

1. List `jool-modules-lts`, `jool-tools` and `jool-tools-openrc` in the
   gateway template's `os.packages`. The shipped gateway templates
   (`configs/platform/templates/dedicated/*/*/gateway.yaml`) already do; an
   ISO built for a gateway-role config also carries them in its offline
   repository. On a Raspberry Pi kernel (`linux-rpi`) the module package is
   `jool-modules-rpi` instead, and the ISO carries that one.
2. Add the `nat64:` section below to the gateway's config. The x10 profile's
   `gatewayd.yaml` carries it commented out; uncommenting it gives a section
   the gateway accepts, ready for your own addresses and translator port.
3. Install or re-provision the node. The gatewayd init script platformd
   writes at first boot runs `modprobe jool` in `start_pre` when
   `nat64.enabled` is true, and loads nothing otherwise. A module that does
   not load is a warning there, not a failed `start_pre`: gatewayd is still
   launched, and it refuses the `nat64:` section. The refused start names the
   missing kernel module in the log; the gateway never reports a translator as
   running when it is not.

```yaml
nat64:
  enabled: true
  prefix: "64:ff9b::/96"
  translator-port: nat640
  pool4:
    uplink: primary
    addresses: ["203.0.113.64-203.0.113.71"]
    port-range-start: 61001
    port-range-end: 65535
  client-zones:
    - name: iot
      vlan: 300
```

Three things refuse the start rather than half-working:

- **The kernel module has to be there.** `jool-modules-lts` is built for
  exactly one `linux-lts` release (`jool-modules-rpi` for one `linux-rpi`
  release), so its version follows the kernel's.
  Upgrade the two together: a kernel upgrade that outruns the module package
  leaves `jool` unloadable, and that shows up as a refused section, never as
  traffic silently passing untranslated.
- **`translator-port` has no default.** It is an OVS internal port on the
  bridge (`ovs-vsctl add-port <bridge> nat640 -- set interface nat640
  type=internal`, then `ip link set nat640 up`) — the host interface the
  gate hands frames to. A wrong guess would be a black hole that reports
  success, so a port with no OpenFlow number or no MAC refuses the start.
- **`pool4` must not overlap anything NAT44 translates to**: a NAT44 pool,
  the single `external-ip`, or a static 1:1 external address. The translator
  and the OVS conntrack NAT each keep their own allocation table; sharing an
  address and port between them produces a collision that looks like packet
  loss. `pool4.uplink` is optional; when set it must name an uplink of an
  enabled `nat:` section.

The `pool4` addresses must be ones the host answers for on the IPv4 side —
typically the uplink's own address, on a port range the host's own sockets
do not use (61001-65535 above) — and the host must forward
(`net.ipv4.conf.all.forwarding=1`, `net.ipv6.conf.all.forwarding=1`): the
translated packet is routed by the host, and the IPv4 server's reply has to
reach it to be translated back. Changing `prefix` recreates the kernel
instance and drops its sessions; changing `pool4` or the timeouts keeps the
sessions that still fit.

`client-zones:` is the policy control. The divert outranks the firewall's
zone gate — nothing routes the translation prefix, so the alternative to
translating is dropping — which means a zone that is not named here gets no
translation. Leaving the list empty diverts every frame addressed to the
prefix.

The client learns the synthesised addresses from DNS64. The platform's DNS
server provides it: set `dns64:` in the DNS configuration
([DNS64](../dns/configuration.md#dns64)) with the same prefix as
`nat64.prefix`. Both default to `64:ff9b::/96`. A client with its own CLAT
needs no DNS64.

The host packet filter needs nothing for the
translator: Jool translates before the input chain and the translated packet
never reaches it, so do not list `translator-port` under `hostfw.unfiltered`.

### The reporting identity

**`control-plane.gateway-id` must be the certificate's Common Name.** The
control plane does not take the reported ID on trust — it compares it to the
Subject CN of the client certificate and refuses the request otherwise, so a
gateway can only ever report its own state and fetch its own configuration.
When `gateway-id` is omitted the gateway node's `id` is used and must match the
same way. gatewayd checks this at startup and refuses to start on a mismatch:

```
gatewayd: control-plane gateway-id "edge-01" does not match the client
certificate Common Name "gw-edge-1" in /etc/gatewayd/idevid.pem; the
control plane binds reported telemetry to the certificate identity
```

The fix is to set `gateway-id` to the CN the certificate actually carries,
or to have the gateway issued a certificate naming the ID you want it to
report under. There is no override.

---

## The host packet filter

The gateway filters traffic to *itself* with nftables (`inet tp_host`, policy
drop), rendered from what it is configured to listen on. You declare only what
the platform does not own:

```yaml
hostfw:
  enabled: true
  extra:
    - interface: eth0            # management leg
      protocol: tcp
      port: 22
      sources: [198.51.100.128/25, fd12:3456:789a:402::/64]
      comment: sshd from the management network
  peers:
    - interface: wan0
      protocol: gre              # or esp
      addresses: [198.51.100.100, 192.0.2.100]
  tunnels: [gre1, gre3]          # BGP and BFD are accepted here
  base-ruleset-path: /etc/nftables.d/tp-host.nft
```

Anything not declared — by you here or by the daemon from its own listeners —
is dropped, and the rendered ruleset says which interface each allow applies
to. `nft list table inet tp_host` shows it, one comment per rule. If you are
rolling this out on a node you reach only over one interface, put that
interface in `unfiltered:` until its listeners are declared; the exception is
printed in the ruleset so it is not forgotten.

## First-hop redundancy

When two gateways serve one plain L2 segment (an environment VLAN or transit),
hosts keep a single default gateway and the pair holds it with VRRPv3.
An enabled `fhrp:` section runs the VRRPv3 speaker as the gateway's `fhrp`
service. Configure the same group on both nodes with
different priorities; the higher priority is master and the other waits.
A group below priority 255 (a non-owner, as in this example) leaves
`accept-mode` at its default `false`, so the master holds the virtual
address but `hostfw` drops traffic to it (RFC 5798 §6.4.3); that drop needs
the host filter, so such a configuration is refused unless `hostfw` is
enabled:

```yaml
hostfw:
  enabled: true
fhrp:
  enabled: true
  groups:
    - vrid: 20
      interface: zone406          # the control-plane zone port platformd creates
      priority: 200               # the peer runs 100
      advert-interval-cs: 100     # 1 s
      addresses: [10.4.6.1/24]
      source: 10.4.6.2            # this node's own address on zone406
    - vrid: 20
      interface: zone406
      priority: 200
      addresses: [fd12:3456:789a:406::1/64]
      source: fe80::3eec:efff:fe71:52ee
```

Failover from a lost master takes about three advertisement intervals plus a
small skew; a cleanly stopped master hands over in well under a second.
`ip addr show zone406` on each node shows who holds the address. The gateway
snapshot does not report the groups. On a filtered gateway `hostfw` admits VRRP
(IP protocol 112, multicast 224.0.0.18 / ff02::12) only on each enabled group's
interface; there is no setting that admits it anywhere else, and none at all
while `fhrp` is disabled. To serve on a non-owner virtual address (for example
a DNS forwarder on it), set `accept-mode: true` on that group and declare the
service in `hostfw` as an `extra` listener; with `accept-mode: false` the
virtual address drop comes before every listener allowance, so an `extra`
listener alone does not make it reachable.

Overlay (VXLAN) segments, including the public address block, do not use
VRRP: every gateway answers for the anycast gateway address locally (EVPN
distributed anycast gateway).

A failover does not carry NAT sessions over: the gateways do not replicate
conntrack state, so a translated connection has to be established again.

## Running services in separate processes (`process:`)

On an internet edge, the parsers that face the internet should not share a
process with the datapath. The `process:` section turns on the supervised
model: `gatewayd serve` starts each supervised process as a child,
dropped to its own privilege class, and restarts it with backoff if it dies.
[supervisor.md](supervisor.md) describes each process in full.

| Process | Runs | Account | Capabilities |
|---|---|---|---|
| `datapath` | `firewall`, `nat`, `load-balancer`, `nat64`, `tunnels`, `fhrp`, `overlay` | root | `CAP_NET_ADMIN`, `CAP_NET_RAW` |
| `hostfw` | `hostfw` | root | `CAP_NET_ADMIN` |
| `rib` | The kernel routes and rules of `routing-uplinks:`, which `tunnels` sends to it. It also starts with `transit`, which sends it no routes | root | `CAP_NET_ADMIN` |
| `wireguard` | The WireGuard interface of the management VPN | root | `CAP_NET_ADMIN` |
| `routing` | `transit`: the BGP speaker | service account | `CAP_NET_BIND_SERVICE` |
| `proxy` | The reverse proxy, when `proxy:` enables it | service account | `CAP_NET_BIND_SERVICE` |
| `dhcp`, `pxe` | One section each | service account | `CAP_NET_BIND_SERVICE` |
| `edge` | `edge` | service account | none |
| `inspection` | `inspection` | service account | none |
| `vpn` | The management VPN | service account | none |

Because `vpn` holds no capability, its admission listener needs a port of 1024
or above (the default is 4433). A desired configuration pushed to the gateway
goes to the `datapath` and `vpn` processes, and a restarted one gets the last
one again: `datapath` reprograms its flows from it, `vpn` re-applies its
enrolments and policies.

```yaml
process:
  enabled: true
  user: gatewayd              # the account the parser processes drop to
  group: gatewayd             # empty: the user's primary group
  runtime-dir: /run/gatewayd  # per-process control sockets
  cgroup-root: /sys/fs/cgroup
  cgroup-parent: gatewayd     # "" runs without cgroup limits
  ready-timeout: 10s
  stop-timeout: 10s
  restart-budget: 5           # restarts allowed within restart-window
  restart-window: 5m
  watchdog-interval: 0s       # how often a child must report; 0 is off
  platform-uids: []           # non-root platformd uids admitted to the
                              # datapath child's live LB/NAT64/perf calls
```

The values shown are the defaults, except `enabled`, which is `false`.

platformd reads the load balancer, NAT64 and perf live from the `datapath`
process's socket (`<runtime-dir>/datapath.sock`). A platformd that runs as root
is admitted; a platformd running as another account needs its uid in
`platform-uids` and membership of the socket's group.
platformd finds the socket through `datapath-socket` in the `gateway`
section of **its own** `sdn:` configuration:

```yaml
# platformd configuration
sdn:
  gateway:
    enabled: true
    datapath-socket: /run/gatewayd/datapath.sock  # <runtime-dir>/datapath.sock
```

It has no default. Unset (single-process mode), the load-balancer and NAT64
verbs answer "unavailable" and perf is measured by platformd's own OVS
connection. Set, platformd dials the socket lazily: it starts before
gatewayd, and a call that cannot reach the `datapath` process answers
"unavailable" until it does.

gatewayd enables the `memory` and `cpu` controllers in each `cgroup-parent`
directory it creates; the `cgroup-root` itself must already offer them to its
children (`cgroup.subtree_control`), which systemd does on a host and a
container needs delegated. Each process's leaf accounting is in the gatewayd
log: `process memory` (`memory.current`, `memory.peak`, `memory.oom_kill`) when
the process stops, and the same `memory` fields on every `process down,
restarting` line, so an OOM kill behind a restart and a process's real peak are
on record. The counters belong to the leaf and carry over a relaunch. A kernel
before 5.19 has no `memory.peak`; the log then shows `memory.peak=absent`.

The account must exist, and **the configuration file and every file it names
must be readable by it**: the child reads them after it drops privileges, and
it exits with an error rather than start without them. For the proxy that
includes its TLS certificate, key and client CAs, and — when a `trust:` scope
uses `tofu` — the pin directory `<data-dir>/trust/tofu-pins`, which the
account must own. For `vpn` it includes the `control-plane:` certificate and
key, through which the child records its leases. A process that has
used up its restart budget stays down, and the gateway status reports it.

The gateway snapshot still shows the BGP peers, read from the routing
process; if that process cannot be reached, the snapshot's `bgp.error` says
why rather than showing a speaker with no peers. The firewall, NAT, host
filter, tunnel, overlay and pipeline sections are read from the `datapath`
process; if it cannot be reached they are left out, and the gateway status
reports those services unhealthy.

## Checking a gateway

```bash
platformctl sdn gateway status --output json
```

For what the gateway actually programmed — the BGP sessions and their BFD
state, the tunnels and which uplink each is pinned to, the uplink routing
tables, the host filter's fingerprint, NAT and the base OVS pipeline — read
its telemetry snapshot:

```bash
# The gateway this node runs
platformctl sdn gateway snapshot

# A gateway that reports to this control plane
platformctl sdn gateway snapshot --gateway-id edge-01-gateway

# Overlay VTEPs admitted for decapsulation
platformctl sdn gateway overlay vteps --gateway-id edge-01-gateway
platformctl sdn gateway overlay vteps get 198.19.255.10 --gateway-id edge-01-gateway
```

Sections are printed only for services the gateway runs. If the Tunnels
section is missing, the tunnels service is not running; a tunnels section with
no rows would mean it runs with nothing configured. When the Overlay section is
present, it shows the local VTEP, admitted VTEPs and the ND counters for punted,
answered, meter-dropped, queue-dropped and fell-through packets. The same
document backs the console's Networking → Gateway page and, when the `metrics:`
section is enabled, the gateway's Prometheus endpoint:

```yaml
metrics:
  enabled: true
  listen: "127.0.0.1:9169"   # scrape at /metrics
```

Every series is named `gatewayd_*` and labelled with the gateway id, so
`gatewayd_bgp_peer_established`, `gatewayd_bfd_session_up`,
`gatewayd_tunnel_up` and `gatewayd_hostfw_installed` alert on the same facts
the snapshot shows. A service the gateway does not run emits no series, so an
alert on a missing series is a real absence rather than a zero.

If a service section is switched off, calls to it answer **503 / unavailable**,
not 404. That distinction is deliberate: the capability exists and is disabled,
which is different from not existing.

A second distinction rides the same 503. When the node has **no gateway service
at all** — a control plane, where gatewayd lives on the edge role — the answer
carries the machine-readable discriminator `SERVICE_NOT_CONFIGURED` (an
`ErrorInfo` detail on gRPC/QUIC/MCP, a `reason` field in the REST body). When
the node *does* host the service and it is merely stopped, the 503 says "not
running" and carries no discriminator.

That is what lets the console's **Networking → Gateway** page show a control
plane the fleet's Reported Gateways plus a quiet "this node does not run
gatewayd" note, while still raising a real error for a gateway node whose
service is down. The prose in the `error` field is operator-facing and is not a
contract — branch on the discriminator.

---

## Addresses: pools before allocations

```bash
platformctl sdn ipam pool create --name tenant-a --cidr 198.18.20.0/24 \
    --gateway 198.18.20.1 --zone trusted --description "Tenant A workloads"

platformctl sdn ipam allocate --pool-id tenant-a --device-id dev-0f21 --hostname web-01
platformctl sdn ipam allocations --pool-id tenant-a
platformctl sdn ipam release --ip 198.18.20.17
```

**`--cidr` cannot be changed later.** `update` has no `--cidr` flag: changing a
pool's range under live allocations would orphan them. Get it right, or replace
the pool.

**`--device-id` is required on allocate.** Addresses belong to devices, which is
what makes the allocation table joinable against the device registry.

The `--zone` must be a zone that exists. A pool declared in an undeclared zone
is rejected at configuration load, not at allocation time.

---

## Announcing address space with BGP

Standing a gateway up beside existing routers for the first time — tunnels and
sessions against the live relays, announcing nothing — is its own procedure:
[Bringing up a gateway beside the existing routers](#bringing-up-a-gateway-beside-the-existing-routers).

The transit speaker does not originate the prefixes in `announce:`: the section
is the default export allowlist for peers without an `export-allow`. The one
prefix a gateway originates itself is the `anycast:` prefix below. The
`platformctl sdn gateway bgp` verbs answer "not configured", because
`platformd` holds no speaker. Peering, prefix filtering, ranking one relay
against another with `local-pref`, `med` and `prepend`, and checking session
state are in the [BGP user guide](../sdn/bgp/user.md).

### Originating an anycast prefix (`anycast:`)

With an `anycast:` section beside `bgp:`, `gatewayd` originates one prefix
only while the gateway deserves to carry it. One owner in the transit
service is the only caller of originate and withdraw for the prefix, so
every withdraw has one author and one reason. Each
round (`interval`) it judges four gates:

- the gateway's own attestation verdict (`device-id`), read from the
  Verifier's verdict log, passed against a signed baseline and is no older
  than `verdict-max-age`;
- when `permit-authorities` are set, the signed announce permit in
  `permit-file` is signed by one of them, names `prefix` and `holder`, and
  is inside its validity window; the file is re-read every round, so a
  renewed permit needs no restart. A section with neither
  `permit-authorities` nor `no-permit: true` is refused;
- when `rpki:` is set, route origin validation of `prefix` and `origin-asn`
  (default: the `bgp:` ASN) through the BGP RPKI validator, holding the
  `roas` given, is not Invalid;
- every TCP health check in `health-checks` connects within its `timeout`.

```yaml
bgp:
  # ... the transit speaker; anycast needs it
anycast:
  prefix: 203.0.113.0/24
  device-id: 1042                  # this gateway's platform device ID
  holder: gw-east-1                # the name announce permits carry
  permit-authorities: [<base64 ed25519 public key>]
  permit-file: /etc/gatewayd/anycast-permit.json
  interval: 5s                     # defaults shown
  fail-threshold: 3
  pass-threshold: 3
  hold-down: 30s
  verdict-max-age: 15m
  verdict-clock-skew: 30s
  verifier-grace: 2m
  health-checks:
    - {name: service, address: 203.0.113.10:443, timeout: 2s}
  rpki:
    validators: [rpki-cache-1]     # the RPKI validator's validator names
    roas:
      - {prefix: 203.0.113.0/24, max-length: 24, asn: 64512}
```

How it behaves:

- A failed health check withdraws after `fail-threshold` failed rounds in a
  row; the prefix is announced again after `pass-threshold` passing rounds
  once `hold-down` has passed since the withdraw. A failed verdict, a
  missing or expired permit and an RPKI-invalid origin withdraw at the next
  round, and so does an error reading the permit or validating the origin.
- The gateway never withdraws as the last announcer it can see: while no
  other announcer of the prefix (with an origin RPKI does not judge Invalid)
  is in its routing table, a failing gate leaves the prefix announced.
  "Can see" is this gateway's own table, so give the gateways a session
  that carries each other's announcements (a session between them, or
  ADD-PATH from the upstream): an upstream advertises only its best path,
  and the gateway it prefers never learns of the others through it.
- A stale verdict always withdraws, last announcer included. While the
  Verifier is unreachable the last verdict read is used for at most
  `verifier-grace`, and only while it is younger than `verdict-max-age`;
  past either bound the prefix is withdrawn.
- A routing error never withdraws. A speaker that crashes withdraws nothing
  by itself: the owner keeps the prefix and originates it again on the
  restarted speaker. Stopping `gatewayd` withdraws nothing either; the
  sessions closing take the route away.

---

## Tunnels to the relays

The transit relays are reached over tunnels declared in `tunnels:`. The section
is the tunnel package's own schema, so every key it documents is accepted:
`name`, `type`, `transport`, `uplink`, `local`, `remote`, `tunnel-ip`,
`tunnel-ipv6`, `mtu`, `ttl`, `key`, and the `ipsec:` / `wireguard:` sections.
Field reference:
[`docs/sdn/tunnel/configuration.md`](../sdn/tunnel/configuration.md).

- **Transport.** `gre` (the default) is what a relay typically speaks. `ipsec`
  wraps the tunnel in ESP with keys taken from the platform key store by
  reference (`ipsec.key-ref`, never the key), and needs the secret store below.
  `wireguard` is refused when the configuration loads in a FIPS build; use
  `ipsec` there.
- **Pinning a tunnel to an ISP.** Declare each WAN's routing table under
  `routing-uplinks:` and name it from the tunnel with `uplink:`, so the
  tunnel's outer packets always leave on the ISP they were sourced from:

  ```yaml
  gateway:
    routing-uplinks:
      - name: isp-a
        interface: eth0
        table: 101                     # 100-252, unique per uplink
        gateway-v4: 198.51.100.1       # gateway-v4 or gateway-v6 is required
        addresses: ["198.51.100.6/29"] # traffic sourced from these uses the table
    tunnels:
      - name: gre-relay-ispa
        type: gre
        uplink: isp-a
        local: 198.51.100.6
        remote: 203.0.113.100
        tunnel-ip: 10.4.128.2/31
  ```

  `routing-uplinks:` is not `uplinks:`: that one lists the NICs the NAT and
  load-balancer services bind to. A tunnel that names an uplink
  `routing-uplinks:` does not declare, or two uplinks sharing a name or table,
  fail when the configuration loads.

  The routes of these tables carry metric 1 and protocol 240
  (`ip route show table 101`). They and their rules stay in the kernel while the
  `datapath` or the `rib` process restarts. `tunnels` reports unhealthy as long
  as one of its routes or rules is not installed.
- **Rekeying.** The tunnel package can rotate an `ipsec` tunnel's keys in place,
  but the gateway never calls it: `ipsec.rekey-interval` (default 8h) is
  reported in the telemetry snapshot and nothing acts on it. To rotate a key,
  change it in the secret store and restart `gatewayd`.

## Keys and passwords: where they come from

Nothing that authenticates a session or encrypts a tunnel is written in the
configuration file. The file names it; the platform secret store holds it. Tell
the daemon where that store is:

```yaml
secret-store:
  quicbaas-addr: cp.example.internal:9443
  quicbaas-transport: grpc   # unix | rest | quic | mcp; empty auto-detects
  timeout: 10s
```

Then reference values from it:

```yaml
gateway:
  bgp:
    peers:
      - name: relay-ispa
        auth-type: md5                                   # non-FIPS builds only
        auth-key-ref: kms://platform/gateway/bgp/relay-ispa
  tunnels:
    - name: gre-relay-ispa
      transport: ipsec
      ipsec:
        key-ref: kms://platform/gateway/tunnel/relay-ispa/out?enc=base64
        peer-key-ref: kms://platform/gateway/tunnel/relay-ispa/in?enc=base64
```

A reference is `kms://<path>`. `<path>` is the secret's path as
`platformctl kms secrets` shows it. Two options refine it: `?enc=base64` (or
`?enc=hex`) decodes the stored text into bytes, which is what a 36-byte ESP key
or a 32-byte WireGuard key needs, and `#<field>` picks one field out of a secret
that holds several. Without `#<field>` the secret must hold exactly one.

`kms://` is the only scheme. A reference with another scheme, and a bare value,
is refused at service start, and the error names the reference.

Store a key with `platformctl kms secrets`. To mint one, generate it there — the
gateway only reads.

Everything about this fails closed, on purpose:

- No `secret-store:` section, and any service that references a secret refuses
  to start. Nothing runs with a reference where a key belongs.
- A `secret-store:` without `platform-ca-file:` is refused: the session to the
  store is verified against the platform CA, and a gateway runs no CA of its
  own, so it needs the platform CA bundle provisioning puts on the node:

  ```yaml
  platform-ca-file: /etc/gatewayd/cp-ca.pem   # the platform CA bundle
  ```

  This is gatewayd's platform anchor: it verifies every platform service the
  gateway talks to — the store, platformd over grpc, the proxy's mTLS callers
  and `trust-class: platform` backends, the control-plane reporter. It is not a
  `trust:` class; there is no strategy to choose. The shipped gateway
  templates set it; removing it means commenting `secret-store:` out too. The
  file is read at each verification, so a rotated bundle needs no restart; a
  bundle not yet delivered fails the verification naming the path.
- A `secret-store:` without the node identity is refused. The session is
  mutual: the gateway checks the store against the platform CA, and the store
  checks the gateway by its provisioned mTLS node identity, so a store that
  requires a client certificate knows which node is reading. That identity is
  the `control-plane:` pair, the same certificate the telemetry reporter
  presents; `secret-store:` has no credential of its own. The pair is needed
  whether or not `control-plane.enabled` is on:

  ```yaml
  control-plane:
    cert-file: /etc/gatewayd/client.pem       # the node identity
    key-file: /etc/gatewayd/client-key.pem
  ```

  A pair that does not load also refuses the start, with an error that names
  the `cert-file`. Like the reporter, gatewayd reads the
  pair once at start: a renewed node certificate takes effect on restart.
- A reference that does not resolve, or that resolves to nothing, refuses the
  service. An empty password is not a password.
- A bare value where a reference belongs is refused rather than used as the
  secret.
- An error about a reference names the reference, never the value it resolves to.

Resolved material is handed to the kernel or to the BGP speaker and then wiped.

## Load balancing

A VIP is identified by protocol, address and port, so every VIP verb except
`list` takes `--address` and `--port` (`--protocol` defaults to `tcp`):

```bash
platformctl sdn gateway lb vip add --protocol tcp --address 203.0.113.10 --port 443 \
    --algorithm round-robin \
    --backend 198.18.20.11:8443:2 --backend 198.18.20.12:8443:1

platformctl sdn gateway lb vip list
platformctl sdn gateway lb vip get --address 203.0.113.10 --port 443
platformctl sdn gateway lb status
```

Backends are `address:port[:weight]` and `--backend` repeats; weight defaults
to 1. `--algorithm` is `hash` or `round-robin`; omitting it uses the service
default. Both spread connections by hash across the weighted backends — there
is no `least-conn`, because the OVS datapath cannot implement it.

**`set-backends` replaces the entire set**, it does not add to it:

```bash
platformctl sdn gateway lb vip set-backends --address 203.0.113.10 --port 443 \
    --backend 198.18.20.11:8443 --backend 198.18.20.13:8443
```

The same verbs are on every transport, REST included
(`/api/v1/sdn/gateway/lb/...`, [api.md §5](api.md#5-load-balancer)).

**Backends are health-probed.** Each TCP backend is probed with a TCP connect;
UDP backends are not probed and are treated as always healthy. A backend leaves
the rotation after `health-check-fall` consecutive failures (default 3) and
returns after `health-check-rise` consecutive successes (default 2);
`vip get` shows each backend's `healthy` flag. The section must set
`algorithm`, `health-check-interval`, a `health-check-timeout` shorter than it, and
`max-backends` (the per-VIP cap); `gatewayd` refuses the section without them.
VIPs can also be declared in the section itself and are installed when the
service starts:

```yaml
load-balancer:
  enabled: true
  algorithm: hash
  health-check-interval: 5s
  health-check-timeout: 2s
  health-check-rise: 2
  health-check-fall: 3
  max-backends: 64
  vips:
    - address: 203.0.113.10
      port: 443
      protocol: tcp
      backends:
        - { address: 198.18.20.11, port: 8443, weight: 2 }
        - { address: 198.18.20.12, port: 8443 }
```

**Clients on the backends' own network need `hairpin-prefixes`.** A backend
replies to whatever source address it sees. For a client elsewhere that is
fine: the reply routes back through the gateway, which translates it back to
the VIP. A client on the same segment as the backend is different. The backend
answers it directly, the reply never reaches the gateway, and the connection
fails. List those client networks and their connections are source-NATed to
the VIP as well, so the backend answers the gateway:

```yaml
load-balancer:
  enabled: true
  hairpin-prefixes: [198.18.20.0/24] # the LAN the backends live on
```

Hairpin clients' connections reach the backend from the VIP address, not from
the client's own; everyone else's keep the real client address.

**A backend `address:port` serves one VIP per protocol.** The gateway steers a
backend's replies back to its VIP by that endpoint alone, so adding a VIP whose
backend already serves another VIP of the same protocol is refused.
Run the service on another port to put it behind a second
VIP.

---

## The trusted reverse proxy

Pools before routes, because a route that references a missing pool fails
validation:

```bash
platformctl proxy pool add     # define the backend pool
platformctl proxy route add    # then the route pointing at it
platformctl proxy reload
```

`platformctl proxy reload` **bumps the configuration version** — it does not
re-read a file from disk. That is how consumers learn there is a new version.

Routes and pools you add this way are persisted through the platform database
and survive a control-plane restart. Routes you want under version
control go in the control plane's `proxy:` section
([configuration](../proxy/engineering.md#8-configuration)); it is seeded at
startup as the base layer and never overwrites a route the API changed.

When a route is reachable, or unreachable, in a way its definition does not
explain, check the zone matrix:

```bash
platformctl proxy zone-matrix
platformctl proxy status
```

---

## Things the proxy will refuse, and why

It validates before it starts. Every one of these is a refusal by design:

**"auth chain required for non-public routes."**
A route that is not public must have authentication configured now, not later.

**"server tls required for non-public routes."**
Authenticating over plaintext is refused at configuration time. There is no
negotiation at request time.

**"route requires mtls but chain has no mtls capability"** (and the token
equivalent).
This is the most important one. A route that asks for a mechanism the chain
cannot perform is an **error**, not a downgrade. The alternative — silently
serving the route with whatever authentication is available — produces a route
everyone believes requires mTLS and which does not.

**"route references unknown pool."**
Create the pool first.

**"route path prefix must start with /"**, **"backend url scheme must be http or
https"**, **"pool requires at least one backend"**, **"backend weight must not be
negative"**.
Structural validation, all at load.

**"zone extractor and matrix must be configured together."**
Half a zone configuration would evaluate every route against an empty matrix,
which fails open in appearance and closed in effect. Configure both or neither.

**"tcp passthrough is not supported."**
Not a missing feature. A passthrough route could not run the auth chain, and
running the auth chain is the reason this proxy exists.

---

## Measuring the datapath

```bash
platformctl sdn gateway perf flows --count 1000 --batch --bridge br-tenant-a
platformctl sdn gateway perf datapath --bridge br-tenant-a
platformctl sdn gateway perf conntrack --zone 12
```

`perf flows` writes to the bridge: it installs `--count` throwaway flows into
table 250, times the install and deletes them again, so it needs `sdn:write`.
The flows sit above every pipeline table and never match traffic. Each flow
expires by itself 60 seconds after its install: if the delete fails, the command
reports an error and the switch removes the flows that are left.

`perf flows` with and without `--batch` measure different things — batched
installation behind one barrier versus one flow at a time. Do not compare the two
numbers.

If these return "unavailable" rather than zeroes, platformd cannot reach the
perf backend: with `datapath-socket` set, the `datapath` process is down or
refuses platformd's uid (see `platform-uids` above). That is a different
problem from an idle datapath, and the status code tells you which you have.

---

## Bringing up a gateway beside the existing routers

This is the procedure that brings a gateway up **beside** the routers it will
eventually replace, with **zero blast radius**: its tunnels and BGP sessions
come up against the live relay, it announces nothing, and the existing routers
stay the only origin of the address space throughout. Nothing here changes what
the internet sees. The cutover — the gateway taking the first-hop addresses and
the sessions — is a separate procedure and is not described here.

Read this section end to end before starting. How the binary and its OpenRC
service get onto the node is in [`docs/installer/`](../installer/). Every step says what it proves and how to
undo it.

### What this proves, and what it deliberately does not

The gateway datapath has three independent halves, and this procedure exercises
them in the only order where a failure is cheap:

| Step | Proves | Blast radius if it fails |
|---|---|---|
| Tunnels up | The transport reaches the relay over both ISPs | none — the relay ignores an extra tunnel |
| Sessions up, announcing nothing | The speaker, its authentication, timers, filters and BFD | none — an iBGP client that exports no path changes no routing table |
| A test prefix originated and withdrawn | The origination path end to end, and that withdrawal is clean | one prefix nobody routes to |

What it does **not** prove, and must not be assumed from a green run:

- **That the ladder is the one the routers apply.** The template carries the
  local-pref values (step 4). What a bring-up cannot show is the ladder
  bearing load: until the cutover the routers' own sessions still carry the
  traffic, so a wrong value here changes nothing and proves nothing.
- **Return-path symmetry.** The template declares one `routing-uplinks:` table
  per ISP and pins each tunnel to its own with `uplink:`, so no static
  relay host routes are needed. What a bring-up cannot show is that the ISP's
  next hop in the template (`gateway-v4`) is the real one; check it against the
  circuit.
- **Encrypted transport.** `transport: ipsec` is selectable per tunnel (keys by
  `ipsec.key-ref`, see [Keys and passwords](#keys-and-passwords-where-they-come-from)). The
  template runs plain GRE.

None of the three is a reason to delay bring-up.

### Preconditions

1. **The node runs gatewayd.** Alpine with OpenRC; `/etc/init.d/gatewayd` and
   the binary come from the installer ([`docs/installer/`](../installer/)), not
   by hand. `rc-service gatewayd status` reports it stopped or running, not
   missing.
2. **platformd is healthy on the same node** and owns the OVS bridge. gatewayd
   attaches to it; it does not create it.
3. **The control-plane identity exists** — `/etc/gatewayd/{client.pem,
   client-key.pem,cp-ca.pem}`, and the client certificate's common name equals
   the config's `gateway-id`. The template sets `control-plane.enabled: true`,
   so gatewayd refuses to start without them. To bring the datapath up before
   the identity exists, set `control-plane.enabled: false`: the telemetry and
   desired-config loops do not run and the gateway is invisible to the control
   plane.
4. **The key store holds the session secrets** under the references the config
   names (`kms://…`). A reference that does not resolve fails the start with a
   typed error and programs nothing — that is the intended behaviour, not a bug
   to work around by inlining a key.
5. **The relay operator is ready.** The relay side needs the changes in
   [Relay-side changes](#relay-side-changes-the-other-operators-work) before any
   session can establish. Coordinate: the gateway retrying
   a refused session is harmless, but you will be debugging the wrong end.
6. **You know the addressing.** In the example addressing of this procedure
   (environment 4 of the [reference network](../architecture/reference-network.md))
   the gateway (`edge-01`) holds node address `10.4.6.2` on the control-plane
   zone (VLAN 406), takes its tunnel `/31`s from the tunnel point-to-point range
   `10.4.128.0/22`, and uses `203.0.113.4` as its public identity until the
   cutover; any existing routers' addresses stay untouched. The template is
   written with environment 18's addresses, in `198.18.0.0/16`.

### Step 1 — tunnels to the relay over both uplinks

Copy
[`configs/platform/templates/dedicated/supermicro/x10/gatewayd.yaml`](../../configs/platform/templates/dedicated/supermicro/x10/gatewayd.yaml)
to `/etc/gatewayd/config.yaml` and replace the addresses with this
deployment's. The `tunnels:` list is one entry per (relay × uplink), so a
single ISP failing leaves a tunnel standing; with a second relay, add its two
entries the same way:

```yaml
  tunnels:
    - name: gre-relay-ispa
      type: gre
      uplink: isp-a                # the routing-uplinks entry it is pinned to
      local: 198.51.100.6          # this gateway's address on the ISP A link
      remote: 203.0.113.100        # the relay
      tunnel-ip: 10.4.128.2/31     # from the tunnel point-to-point range
      tunnel-ipv6: "2001:db8:0:1::/127"
    # … one per (relay × uplink)
```

Take each tunnel's `/31` from the environment's tunnel point-to-point range
(`10.4.128.0/22`), never its first `/31` (`10.4.128.0/31` is the reserved
gateway HA sync link). If existing routers run tunnels of their own, keep
their addresses out of that range: reusing one silently steals a live
session.

The shipped template carries the `transit:` and `bgp:` sections, so the
sessions in step 2 come up from the same file. The transit service, and with it
the BGP speaker, starts whenever a `bgp:` section exists; `transit.enabled:
false` does not stop it. To bring up the tunnels alone, leave the `bgp:`
section out and set `transit.enabled: false`.

Start the daemon and confirm the interfaces exist and carry their
addresses:

```sh
rc-service gatewayd start
ip -brief link show type gre
ip -brief addr show gre-relay-ispa       # expect BOTH the /31 and the /127
```

> **Return-path note.** Each tunnel's `uplink:` pins its outer packets to the
> routing table of the ISP they are sourced from, so the kernel does not
> hash them across both ISPs. Confirm it with `ip rule show` (a rule per
> uplink address and per tunnel) and `ip route show table 101`; if the
> template's `routing-uplinks:` are removed, add a host route per relay by hand:
> `ip route add 203.0.113.100/32 via <ispa-gateway> dev <ispa-if>`, and record
> it, because the [rollback](#rollback) removes it.

**Undo:** `rc-service gatewayd stop` removes every tunnel the daemon created.

### Step 2 — iBGP sessions that announce nothing

The `bgp:` block establishes one session per tunnel. Three properties make this
step safe, and all three are visible in the template:

- **`announce:` is empty.** It is the export allow-list; with RFC 8212
  default-deny in force, an empty list means the session exports no path at
  all. The routers remain the only origin.
- **`max-prefixes` is small** (10). The relay sends a default route and nothing
  else; a relay that suddenly offers a full table tears the session down instead
  of filling the gateway's RIB.
- **`import-allow` is explicit** — default route only, v4 and v6.

Authentication: the template's sessions use TCP-MD5. The template also carries a
TCP-AO keychain, but GoBGP 4.9 has no field binding a keychain to a session, so
a peer asking for `tcp-ao` is refused at start rather than run unauthenticated.
**A FIPS build refuses `md5`** — bring-up therefore runs a non-FIPS build;
record that decision for this deployment.

Restart and watch the sessions come up:

```sh
rc-service gatewayd restart
tail -f /var/log/trusted-platform/gatewayd.log
```

Confirm from the relay side; the platform's own BGP verbs do not reach the
speaker (see [Known gaps](#known-gaps-at-bring-up)):

```sh
# on the relay
birdc show protocols all | grep -A5 <the new client>
```

Expect `Established`, and BFD up if the relay has it enabled. Expect **zero**
routes received from the gateway. A session that establishes and exports
something is a misconfiguration: stop and re-read `announce:`.

**Undo:** `rc-service gatewayd stop`. It closes the sessions; nothing the relay
learned changes, because it learned nothing.

### Step 3 — originate one test prefix, then withdraw it

Use a prefix **the routers do not announce** and nobody routes to. Add it to
the export allow-list and restart:

```yaml
    announce:
      ipv4: ["203.0.113.128/25"]     # a test slice of your space that nothing routes to
      ipv6: []
```

```sh
rc-service gatewayd restart
```

Verify at the relay; with more than one, at **every** relay:

```sh
birdc show route where net ~ [ 203.0.113.128/25 ]
birdc show route all 203.0.113.128/25        # the session is iBGP: the AS path is empty
```

Then remove it and restart again, and confirm it is gone from every relay
within the hold time. A prefix that lingers after withdrawal is the finding
this step exists to catch — investigate before going further, because the
cutover depends on clean withdrawal.

> The verbs `platformctl sdn gateway bgp announce --prefix` and `withdraw
> --prefix` exist, but platformd has no link to gatewayd's speaker and answers
> "not configured". The config plus a restart is the way to announce.

**Undo:** remove the prefix from `announce:`, restart, verify absence.

### Step 4 — traffic-engineering parity

When the gateway is to replace routers that rank their sessions, it must rank
its own the same way: a local-pref ladder applied **inbound** on each session,
and any MED the routers send outbound. The template carries a two-session
ladder:

| Session | Tunnel | local-pref (import) |
|---|---|---|
| ISP A to the relay | `gre-relay-ispa` | 200 |
| ISP B to the relay | `gre-relay-ispb` | 100 |

**An AS-path prepend that steers inbound traffic is not the gateway's.** It
belongs to the relay's own eBGP policy toward its upstream. Adding one to the
gateway's export would lengthen the path every relay re-announces and shift
inbound traffic.

**Verify.** The ladder ranks the paths the gateway *imports*, so it is never
visible at the relay; check it in the gateway's log, where each `adding BGP
peer` line carries `import_attributes` with the value. What the relay
does show, with step 3's test prefix originated, is the path the gateway
exports: any MED on it must be the one the routers send, and it must carry no
AS-path prepend.

```sh
birdc show protocols all <gateway-session>
birdc show route all where proto = "<gateway-session>"
```

Withdraw the test prefix again when done.

**If a value disagrees with the routers, fix the template and restart
gatewayd.** Do not adjust the relay to match: preference configured at the
relay is not preference the gateway owns, and it would silently change
behaviour when the routers' own policy leaves with them at cutover. Read any
MED the routers set off the routers themselves; the template sets none.

### Relay-side changes (the other operator's work)

These are changes on the relay hosts, not on the platform. They are listed here
so both ends are planned together; the authority for the current relay topology
is the relay operator's own documentation, not this file, and **no credential
or device configuration from that side belongs in this repository**.

1. **Accept the gateway as an additional iBGP client** — one neighbour per
   tunnel, same AS, `next hop self`, import filtered to the site's own prefixes,
   export limited to the default route, matching MD5 secret.
2. **The tunnel interfaces** at the relay end of each new tunnel, with the
   matching addresses from step 1, brought up at boot like the existing ones.
3. **Firewall**: proto 47 from the gateway's two WAN addresses, and the session
   traffic inside each new tunnel interface.
4. **BFD**, if the relay runs it for the existing clients — same intervals as
   the template.
5. **Confirm the ROAs** for the announced space are valid for the origin AS
   before the cutover; upstreams that drop RPKI-invalid announcements will drop
   the gateway's the moment it originates.

### The host packet filter

`hostfw:` is what stands between the WAN and the daemon's own sockets, and its
allowances are deliberately narrow:

- **GRE (proto 47) only from the relay addresses**, only on the WAN links.
- **BGP (179) and BFD (3784) only on the tunnel interfaces** — never on the WAN
  links themselves, so a scan of the public address finds nothing.
- ICMP and ICMPv6 rate-limited, with neighbour discovery always allowed.

Verify after the sessions are up:

```sh
nft list table inet tp_host
nmap -Pn -p 179,3784 <the gateway's public address>     # both filtered
nmap -Pn -p 179 <the gateway's tunnel address>          # open from the relay only
```

A listener that answers on the WAN address is a finding: the inventory the
service renders from is the set of listeners the daemon declared, so an
unexpected open port means something is listening that nobody declared.

### Verification checklist

Run all of it, in order, before calling bring-up done:

- [ ] All tunnel interfaces exist and hold their addresses (`ip -brief addr`).
- [ ] Every session **Established** at the relay, and holding for at least one
      full hold-timer cycle without a flap.
- [ ] BFD up on every session that has it enabled.
- [ ] **Zero** prefixes received from the gateway at any relay.
- [ ] The existing routers' sessions are unchanged — same count, same uptime,
      no flap in their logs during the whole procedure. *This is the one that
      matters: bring-up is a success only if nothing else moved.*
- [ ] The test prefix appeared at every relay and disappeared cleanly.
- [ ] While it was up, the relay recorded **no** AS-path prepend from the
      gateway, and no MED the routers do not send.
- [ ] `nft list table inet tp_host` shows the intended allowances and a `drop`
      policy; the port scan above is filtered on the WAN address.
- [ ] The control plane shows the gateway reporting (`/api/v1/gateway/state`),
      and its snapshot's service statuses match what is actually running.
- [ ] The node's own management access still works from a second session that
      you opened **before** starting.

### Rollback

In reverse order, and each step is independent:

1. Remove the test prefix from `announce:` and restart.
2. `rc-service gatewayd stop` — every tunnel, session and flow the daemon
   created goes with it. The base pipeline is removed. On a bridge provisioned
   `secure` (the prescribed mode) the fail-mode is left as it is and platformd's
   own flows keep working; on a bridge provisioned `standalone` the fail-mode is
   restored, and Open vSwitch flushes every flow on the bridge when it changes,
   platformd's included.
3. Remove the static relay host routes added in step 1's note.
4. `rc-update del gatewayd default` if the node should not start it again.

platformd is untouched throughout: it owns the bridge, gatewayd only adds to it
and cleans up after itself on stop.

### Known gaps at bring-up

| Gap | Effect on bring-up |
|---|---|
| Nothing drives `Rekey` on a timer for `ipsec` tunnels | Keys rotate by service restart |
| `platformctl sdn gateway bgp status`, `peers`, `routes`, `announce` and `withdraw` reach no speaker: every transport answers "not configured" ([api.md](api.md) §3) | Sessions are checked at the relay; announce and withdraw are config plus restart |
| GoBGP 4.9 cannot bind a TCP-AO keychain to a session | TCP-MD5 and a non-FIPS build for bring-up |
| Transit starts whenever `bgp:` exists | `transit.enabled: false` does not gate it; the section must be absent to keep the speaker out of a start |

---

## Troubleshooting

**A service section does nothing and reports no error.**
Check the spelling in configuration. `load-balancer` has a hyphen and
`management_vpn` an underscore; the other section names are single words. An
unknown key under `gateway:` is ignored without an error.

**Startup fails with `is enabled but cannot run`.**
The backend of that section cannot run on this node, and the message carries the
reason: for example, `nat64` without the Jool kernel module. Correct the cause or
disable the section. The gateway will not start a service it cannot back.

**Startup fails with `enabled without injected runtime dependencies`.**
The daemon has no runtime for that section. `management_vpn` always fails this
way; disable it.

**Startup fails with `parsing configuration section proxy.listeners`.**
A proxy listener `address` is not `host:port`. The host packet filter derives
its inventory from those addresses, so a malformed one is refused rather than
left unfiltered.

**Calls to a capability return 503.**
The service section is disabled. Enable it in the gateway's configuration —
which the control plane authors, not the gateway. If the 503 carries
`reason: SERVICE_NOT_CONFIGURED` you are talking to a node with no gateway
service at all — a control plane, not a gateway.

**"service already active" / "service not active".**
Starting a running service or stopping a stopped one. Both are reported rather
than silently ignored.

**Gateway configuration keeps reverting.**
It is supposed to. The control plane authors desired configuration and the
gateway fetches it. Change it at the control plane.

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport, and the gaps
- [architecture.md](architecture.md) — the service sections, the proxy auth
  chain, trust boundaries
- [`docs/sdn/`](../sdn/) — bridges, ports, port authentication, zones, overlay
