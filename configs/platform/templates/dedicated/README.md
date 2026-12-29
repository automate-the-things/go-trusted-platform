# Dedicated Deployment Profile

Three-node reference architecture: one control-plane, one gateway, one
compute worker. Each role runs on its own physical box.

For single-box or cluster topologies, see the sibling profiles:
- [`../single-node/`](../single-node/) — everything on one host (lab / edge)
- [`../high-availability/`](../high-availability/) — a three-member Raft control plane and a compute pair for the x10; no gateway template

---

## Topology

```
                         Internet
                  ISP A ─────┴───── ISP B         (1G WAN ports, gateway only)
                           │
                    ┌──────▼──────┐
                    │   edge-01   │  gatewayd + platformd (client)
                    │   gateway   │  role: gateway (routes, NATs)
                    └──────┬──────┘
                           │ bond0 → br-fabric, port class gateway
                           │ (1800, 1801, 1804-1806, 1808)
              Platform switch pair (pure L2, MTU 9216)
                           │ bond0 → br-fabric, port class hypervisor
                           │ (1801, 1803-1808, native 1805)
             ┌─────────────┴─────────────┐
        ┌────▼────┐                 ┌────▼────┐
        │  cp-01  │                 │compute-01│
        │   CP    │ platformd       │ compute │ platformd
        │         │ (server)        │         │ (client)
        └─────────┘                 └─────────┘
   BMCs: access ports on management (1802), port class bmc
```

Every node's data trunk is an **OVS bond of two 10G NICs on `br-fabric`**,
created natively by `platformd` over the OVSDB wire protocol at runtime (no
kernel bonding driver, no `ovs-vsctl` fork). The Raspberry Pi templates differ:
see [`raspberrypi/README.md`](./raspberrypi/README.md). Workloads attach to a separate
integration bridge, **`br-int`**, which never carries the trunk.

---

## Role Responsibilities

| Role | Binaries | Owns |
|------|----------|------|
| **Control plane** (`cp-01`) | `platformd` (server mode) | CA + ACME server, authoritative DNS zones (internal + public), IAM, KMS, QuicBaaS storage, OVS master |
| **Gateway** (`edge-01`) | `platformd` (client), `gatewayd` | BGP edge, the only router on the platform tier, firewall, NAT, load balancer, L3 egress, WAN-side TLS termination |
| **Compute** (`compute-01`) | `platformd` (client) | QEMU/KVM VMs, Podman containers, local workload storage |

**Gateway and compute are ACME-enrolled clients of the control plane's
CA.** First-boot platformd on those nodes registers with
`https://<cp-hostname>.<internal-domain>:9443/api/v1/acme/directory`,
completes a challenge, and receives the production webservice
certificates. The root CA bundle is baked into the install ISO so the
first ACME connection can verify TLS before any cert has been issued.

The platform listener (`tls-port: 9443`) of every `gateway.yaml` and
`compute.yaml` here, Supermicro X10 and Dell R640 alike, sets
`certificate.acme.challenge: device-attest-01`, so its certificate comes from
the control-plane CA and not the node's own. The reporting collector and the
bootstrap orchestrator's post-install health probe verify that listener
against the platform anchor by its subject CN; a locally-issued certificate
fails both. [`supermicro/x10/README.md`](./supermicro/x10/README.md#certificate-identity-which-ca-issues-what)
explains why. `control-plane.yaml` has no challenge: it is the CA.

---

## Network Architecture

### Bond / Bridge

- **`bond0`** is an OVS bond port on `br-fabric` — *not* a Linux kernel
  bond netdev. Mode: `balance-tcp` with `lacp: active`. Members: the two
  10G ports (`eth6` + `eth7` on the Supermicro X10, `ens2f0` + `ens2f1` on
  the Dell R640).
- **`br-fabric`** is the Open vSwitch bridge that carries the physical
  trunk, created by `platformd` over native OVSDB (`initOVSBridge`,
  `pkg/app/sdn.go`). The host's own zone addresses are OVS internal
  ports on it, tagged with the zone's VLAN.
- **`br-int`** is the integration bridge for VM and container ports. It has
  no uplink and never carries the trunk; workloads reach the network only
  through the overlay.
- NIC member interfaces are brought up as raw manual-configured interfaces
  in `/etc/network/interfaces`. OVS claims them when `ovsdb-server` +
  `ovs-vswitchd` start at boot.

### Overlay Underlay

The gateway templates enable the overlay without IPsec, so they name its
underlay explicitly: `sdn.overlay.underlay-interface: zone1801` (the fabric
zone's internal port on `br-fabric`, VLAN 1801) and `sdn.overlay.vtep-address`
the gateway's fabric address `198.18.1.2`. Nothing falls back to loopback: an
overlay without IPsec that lacks the underlay interface refuses to start
with `OverlayVTEPSettingError`, and an unset `vtep-address` falls back
only to the platform `public-ipv4` key (see
[public addresses](../../../../docs/daemon/configuration.md#public-addresses)). A node that enables the overlay
uses its own fabric address. The control-plane and compute templates leave
the overlay disabled. See `docs/sdn/overlay/configuration.md`.

### Host Addressing by Role

A host holds an address only on the zones it uses (reference network,
"Host addressing"); the VLANs it passes through to guests get none.

| Node | Role | Zone addresses | Platform VRF |
|------|------|----------------|--------------|
| edge-01 | `gateway` | `.2` on transit, fabric, quarantine, provisioning, control-plane, backup; answers for `.1` | `198.18.144.2/32` |
| cp-01 | `control-plane` | fabric `198.18.1.10`, control-plane `198.18.6.10` | `198.18.144.10/32` |
| compute-01 | `compute` | fabric `198.18.1.20`, hypervisor `198.18.3.20`, storage `198.18.7.20` | `198.18.144.20/32` |

`network.role` drives the installer's checks and what it writes:

- control-plane and compute hosts never forward (`ip-forward: false`), and
  the installer writes a host firewall that drops traffic between
  interfaces; a static address outside the role's zones, or a DHCP
  interface, fails validation;
- the gateway is exempt: it routes and NATs by role;
- the platform-VRF address lives in a Linux VRF, not on an underlay
  interface. Nothing attaches that VRF to the overlay yet, so the address is
  not reachable from other hosts, and a compute node has no route of its own
  to the control-plane zone.

### DNS Resolution

Each node runs a **local `dnsmasq`** on `127.0.0.1:53`. dnsmasq's
upstream (`server=`) is the control plane's internal DNS on
`<cp_ip>#<port>`, where `<port>` is the control-plane template's
`dns.internal.port` (`9053` when unset). Bootstrap reads it from that
template, so moving the port there moves every node's forwarder with it.
Why this pattern?

- `platformd` serves DNS on unprivileged ports (`dns.internal.port`,
  default 9053, and `dns.public.port`, default 8053).
- libc resolvers always query port 53, so clients need something
  listening there.
- Local `dnsmasq` with an explicit port forward (`server=<cp_ip>#<port>`)
  answers on port 53 and asks the control plane on the port it serves.

`/etc/resolv.conf` on every node:
```
search <public-domain> <internal-domain>
nameserver 127.0.0.1
```

The gateway and compute templates for the Supermicro X10 and the Raspberry Pi
name two upstreams under `network.dnsmasq.upstream-servers`: the internal zone
goes to port 9053 and every other query to port 8053 of the control plane.

The bootstrap orchestrator fills the search list from the node's resolved
`domain` and `internal-domain`, then `platform.domain` and
`platform.internal_domain` in `bootstrap.yaml`, each name once.

### Environment and Zones

Every number comes from `sdn.environment`; the templates use environment
18 on the `198.0.0.0/8` base. That gives the environment `198.18.0.0/16`,
which lies inside the RFC 2544 benchmarking range (`198.18.0.0/15`). The zone
at offset _n_ is VLAN `18·100+n` with `198.18.n.0/24` and `<ULA>:180n::/64`; the upper half of the /16
(`198.18.128.0/17`) is the IPAM pool. Inside a zone subnet: `.1` the gateway,
`.2`/`.3` the gateway nodes, `.10`–`.19` control-plane nodes, `.20`–`.49`
other static hosts, `.50`–`.254` DHCP where the zone serves it.

| Zone | VLAN | IPv4 | Purpose |
|------|------|------|---------|
| transit | 1800 | 198.18.0.0/24 | Gateway edge: upstream handoff and peering (gateway ports only) |
| fabric | 1801 | 198.18.1.0/24 | VXLAN underlay: VTEPs and EVPN |
| management | 1802 | 198.51.100.0/24 | BMCs only (BMC access ports only) |
| hypervisor | 1803 | 198.18.3.0/24 | Live migration |
| quarantine | 1804 | 198.18.4.0/24 | Non-compliant nodes: authentication and remediation |
| provisioning | 1805 | 192.0.2.0/24 | Onboarding: DHCP, PXE, DNS, ACME (the hypervisor trunk's native VLAN) |
| control-plane | 1806 | 198.18.6.0/24 | Control-plane nodes |
| storage | 1807 | 198.18.7.0/24 | Storage traffic |
| backup | 1808 | 198.18.8.0/24 | Backup traffic |

Two of these subnets are not derived from the environment number. The
templates set management and provisioning under `sdn.environment.overrides`.

| IPAM range | Prefix | Use |
|------------|--------|-----|
| tunnel point-to-point | 198.18.128.0/22 | /31 links; `198.18.128.0/31` is reserved for a link between two gateways |
| loopbacks | 198.18.132.0/22 | /32 loopbacks |
| service VIPs | 198.18.136.0/21 | platform service VIPs |
| platform-VRF hosts | 198.18.144.0/20 | one address per attested host |
| tenant default | 198.18.192.0/18 | tenant overlay subnets |

The zone pools and the IPAM ranges are seeded into IPAM at startup; the
templates declare no networks or pools. `public` and tenant networks are
overlays, not zones. A site that cannot follow the reference overrides
single zones under `sdn.environment.overrides` (VLAN, subnet, subnet6)
instead of renumbering.

---

## Config Delivery

With a shared ISO, the per-node config is not baked in. The bootstrap
orchestrator:

1. Merges the role template named in `bootstrap.yaml`, the node's
   `overrides_file` and its inline `overrides:`.
2. Publishes the result to the pxeboot HTTP server at
   `/config/mac/<mac-dashed>/installer.yaml` for **every** MAC the
   node has (YAML-declared + BMC-discovered).
3. ISO boots the target, `autoinstall.sh` discovers its MAC, fetches
   the per-MAC config via the `platform_config=` kernel cmdline URL
   (baked by `platformctl iso create --config-server`), and installs.

See [`docs/architecture/bootstrap-flow.md`](../../../../docs/architecture/bootstrap-flow.md)
for the full flow and the orchestrator's phase diagrams.

---

## Override Precedence

Templates at this level are **deployment-agnostic** — they declare role
behavior, not site-specific addresses. Operators layer in site values
via `overrides_file` (external) + `overrides:` (inline in
bootstrap.yaml):

```
Template (this directory)
  └── platform: global identity (bootstrap.yaml)
      └── overrides_file (per node)
          └── overrides: (inline, bootstrap.yaml; wins)
```

Each layer wins over the one above it. A non-empty `platform:` value
(`domain`, `hostmaster`, `tenant_id`, `environment`) replaces the template's
example value, and a node's own overrides still win over it. An override that
only repeats the `platform:` value is refused. Keys that a node
entry has its own field for (`os.hostname`, `network.interfaces` and the
`bmc:` address, username, password and protocol) are refused in an override.

---

## Templates

| File | Role | Notes |
|------|------|-------|
| [`supermicro/x10/control-plane.yaml`](./supermicro/x10/control-plane.yaml) | CP | Embedded ACME server, DNS :9053 / :8053, QuicBaaS, KMS, IAM |
| [`supermicro/x10/gateway.yaml`](./supermicro/x10/gateway.yaml) | GW | Enrolls with CP via ACME, BGP, firewall |
| [`supermicro/x10/gatewayd.yaml`](./supermicro/x10/gatewayd.yaml) | GW | The gateway daemon's own configuration, `/etc/gatewayd/config.yaml` |
| [`supermicro/x10/compute.yaml`](./supermicro/x10/compute.yaml) | Compute | Enrolls with CP via ACME, QEMU/KVM + Podman |
| [`dell/r640/`](./dell/r640/) | CP, GW, Compute | The same three roles for the Dell R640 (untested) |
| [`raspberrypi/cm4/control-plane.yaml`](./raspberrypi/cm4/control-plane.yaml), [`raspberrypi/rpi4/control-plane.yaml`](./raspberrypi/rpi4/control-plane.yaml) | CP | Compute Module 4 and Pi 4 factory SD-card images; standalone |
| [`raspberrypi/rpi4/gateway.yaml`](./raspberrypi/rpi4/gateway.yaml), [`raspberrypi/rpi4/gatewayd.yaml`](./raspberrypi/rpi4/gatewayd.yaml) | GW | Pi 4 with a second Ethernet adapter on USB 3; one WAN uplink |
| [`raspberrypi/rpi4/compute.yaml`](./raspberrypi/rpi4/compute.yaml) | Compute | Pi 4 factory SD-card image (`diskimage create --target rpi --role compute`); one port, zone VLANs on `eth0` — [`raspberrypi/README.md`](./raspberrypi/README.md) |
| [`raspberrypi/rpi5/compute.yaml`](./raspberrypi/rpi5/compute.yaml), [`raspberrypi/rpi5/control-plane.yaml`](./raspberrypi/rpi5/control-plane.yaml) | Compute, CP | **Experimental**: the rpi4 roles on a Pi 5 (`--model rpi5`); TPM, console and Ethernet unvalidated — [`raspberrypi/README.md`](./raspberrypi/README.md) |

---

## Key Config Sections

### `debug: true | false`

When `true`, the installer:
- installs `openssh` and enables `sshd`
- puts `platform_debug=1` on the installed kernel command line

The templates ship `false`; the installer then adds no SSH server.

The installer sets the root password from `os.root-password` in both cases,
for the local console and Serial-over-LAN. Set it in the node's overrides.

### `sdn.environment` + `sdn.ovs` + `network`

```yaml
sdn:
  environment:
    id: 18
    base: 198.0.0.0/8
    ula: fd12:3456:789a::/48   # generate your own random global ID
  ovs:
    socket: /var/run/openvswitch/db.sock
    bridge: br-fabric

network:
  role: control-plane
  ip-forward: false
  platform-vrf:
    address: 198.18.144.10/32
  bridges:
    - name: br-fabric
      type: ovs
      interfaces: [bond0]
    - name: br-int
      type: ovs
  bonds:
    - name: bond0
      type: ovs            # Important: ovs, not linux
      bridge: br-fabric
      mode: balance-tcp
      lacp: active
      interfaces: [eth6, eth7]
      vlans:
        - {zone: fabric, ipv4-address: 198.18.1.10/24, auto-start: true}
        - {zone: control-plane, ipv4-address: 198.18.6.10/24, auto-start: true}
```

`platformd` reads `network.bonds` at startup and creates the OVS bond via
OVSDB wire protocol (`initOVSBonds`, `pkg/app/sdn.go`); each `vlans[]`
entry becomes an OVS internal port tagged with its zone's VLAN.

### `sdn.fabric` — switch ports by class

The control-plane template carries the switch fabric. Every platform port
has a class, and its allowed VLANs, native VLAN and MTU 9216 are derived
from the environment; no port is trunked the whole block.

| Class | Mode | VLANs (block 18) |
|-------|------|-----------------|
| `gateway` | trunk | 1800, 1801, 1804-1806, 1808 |
| `hypervisor` | trunk | 1801, 1803-1808, native 1805 |
| `bmc` | access | 1802 |
| `mgmt-uplink` | trunk | 1802 |
| `peer-link` | trunk | every zone of the block (`peers[].peer-link-ports`) |

```yaml
sdn:
  fabric:
    switches: [...]
    peers:
      - {switch-a: switch-01, switch-b: switch-02, peer-link-ports: [Ethernet1/49, Ethernet1/50]}
    ports:
      - {switch-id: switch-01, port: Ethernet1/3, class: gateway, description: edge-01 data}
      - {switch-id: switch-01, port: Ethernet1/25, class: hypervisor, description: cp-01 data}
      - {switch-id: switch-01, port: Ethernet1/41, class: bmc, description: edge-01 BMC}
```

### `dns.internal.port: 9053` + `dns.public.port: 8053`

Clients reach the control plane's DNS through their local `dnsmasq`
(see [DNS Resolution](#dns-resolution) above).

### `ntp` — Time Synchronization

All three role templates ship an `ntp:` section. Time is a trust
primitive here: TPM attestation freshness, ACME issuance, DANE/DNSSEC
signature windows and JWT validity are all meaningless against a wrong
clock, and a node that boots with no time daemon runs on whatever its
RTC says.

| Role | Mode | Sources | Serves |
|------|------|---------|--------|
| control-plane | `both` | `198.18.6.1` (the gateway, preferred) + `pool.ntp.org` | `198.18.6.0/24`, `192.0.2.0/24` with NTS as `cp.example.internal` |
| gateway | `consume` | `cp.example.internal` (control plane) over NTS | — |
| compute | `consume` | `cp.example.internal` (control plane) over NTS | — |

platformd does not implement NTP: chrony is a mandatory install package
and platformd renders `chrony.conf`, manages the OpenRC service, and
reads sync state from its control socket. The startup gate blocks
bring-up (120s) after network setup and before TPM/CA init; on timeout
the node boots flagged `time-unsynced` in health status.

**Nodes name the control plane, they do not address it.** RFC 8915 key
establishment is a TLS handshake, and chronyd verifies the NTS-KE
certificate against the name in its own `server` directive. Platform
certificates carry DNS SANs only, so an IP address in
`ntp.consume.upstream` can never validate — the node then never
synchronises and burns the full 120s gate at every boot. The name
`cp.example.internal` resolves through the same path the ACME directory
URL already uses: the node's local dnsmasq forwards the internal zone to
the control plane's internal DNS server, whose zone carries the `cp` A
record. No `/etc/hosts` entry is involved, and a change of the control
plane's address needs no node re-render.

The name has to satisfy **two** conditions, not one, and they are checked
in different places:

| Condition | Where it lives | What a miss looks like |
|---|---|---|
| The served certificate carries the name | `ntp.serve.nts.server-names` on the control plane | The NTS-KE handshake fails; chronyd reports the source unreachable and never says why |
| The address the name resolves to is inside the allow list | `ntp.serve.listen-networks` on the control plane | The handshake **succeeds** and the node is then refused time; everything looks configured and the clock never moves |

The second condition is easy to miss because the first one passing makes
the configuration look correct. platformd resolves every configured
server name at bring-up and at each certificate renewal and drives the
control plane's `ntp` health component to degraded under one of two
markers:

- **`nts-name-unreachable`** — the name resolved onto a segment
  `listen-networks` refuses. The message names the name, the address and
  the allow list. Reconcile by widening `listen-networks` to that
  segment, or by publishing the name on a segment already listed.
- **`nts-name-unresolvable`** — the name did not resolve on the control
  plane at all, and the message carries the resolver's own error. Nodes
  forward the internal zone through the control plane, so a name it
  cannot resolve is one no node can reach. Publish the record, or repair
  the resolver.

They are never merged: an unresolvable name has no address, so it is not
reported as one the allow list refuses. The platform reports the mismatch
and does not choose for you.

Entries in `server-names` are DNS names; an IP address is rejected at
configuration validation. The certificate is platform-CA-issued by the
renewal sweep (first boot writes a self-signed one only so the daemon can
start), and the platform CA is already in every node's system trust store
from the install ISO
(`/usr/local/share/ca-certificates/trusted-platform-ca.crt`), which is
what makes the handshake verify with no extra anchor to distribute.

`serve.listen-networks` is an explicit CIDR allow-list — never
`0.0.0.0/0`. Change the upstream names and the served
`ntp.serve.nts.server-names` together in your override file when your
domain differs; change the edge-router address when yours differs.

Full schema: `docs/device-templates.md` (Time Synchronization).
API surface: `docs/ntp/api.md`.

### `os.kernel-modules`

```yaml
os:
  kernel-modules:
    - igb      # Supermicro X10 1GbE
    - ixgbe    # Supermicro X10 10GbE SFP+
    - e1000e
    - i40e
    - ice
    - openvswitch
    - vxlan
    # NOTE: no `bonding` module — we use OVS bonds, not Linux bonds
```

### `webservices[].certificate.sans`

Deployers should override `certificate.sans` in their override file so
the ACME-issued certificate has the correct DNS SANs for the node's
FQDNs. Example:

```yaml
webservices:
  - name: internal
    certificate:
      sans:
        dns:
          - cp-01.cp.example.internal
          - cp-01.example.com
        ips:
          - 198.18.6.10
```

---

### `trust.bmc` — BMC Trust Chain

Every template here with a `bmc:` section ships a `trust.bmc` scope beside it.
The Raspberry Pi gateway has neither. This configures the TLS trust chain used when the platform
connects to BMC endpoints (Redfish HTTPS, IPMI-over-TLS, vendor CGI).

```yaml
trust:
  bmc:
    # BMC endpoint trust chain. First strategy to succeed wins.
    strategies: [dane, spki, tofu, ca-file]
    dane:
      dns-server: "198.18.6.10:8053"       # CP public DNS (GW/compute)
      # dns-server: "127.0.0.1:8053"     # for CP itself
```

TLSA records are published at `_443._tcp.<hostname>-bmc.<internal-zone>` by
the BMC enroll ceremony and the AutoCertManager rotation hook.

`tofu` (trust on first use) records the public-key hash (SPKI) of the
certificate the BMC presents at the first contact, and later connections must
match it. The R640 compute template leaves it out. Once the TLSA records are
published, drop it in the node's overrides:

```yaml
trust:
  bmc:
    strategies: [dane, spki, ca-file]
```

See [`docs/device-templates.md`](../../../../docs/device-templates.md#bmc-trust-chain-trustbmc)
for the full chain semantics and the TLSA naming convention.

---

### `platform-ca-file` — The Platform Anchor (gateway role)

The gateway templates set a top-level `platform-ca-file:`. It is the
platform CA bundle provisioning delivers to the node, and it is gatewayd's
platform anchor: every platform service the gateway talks to is verified
against it. That includes the platform secret store (`secret-store:`), so it
stands behind every `kms://` reference the gateway
configuration carries — the BGP neighbour passwords, the TCP-AO master keys,
the ipsec and wireguard keys — as well as platformd over grpc, the proxy's
mTLS callers and `trust-class: platform` backends, and the telemetry reporter.

```yaml
platform-ca-file: /etc/gatewayd/cp-ca.pem
```

It is not a `trust:` class and there is no strategy to choose: a
platform-issued certificate chains to the platform CA and to nothing else.
platformd derives the same anchor from the chain that issued its IDevID;
gatewayd takes it from this bundle file.

Without it, a gateway with a `secret-store:` refuses to start
(`secrets.ErrTrustRequired`) rather than starting into a daemon whose every
secret reference fails at service start. The file is read at each
verification, so a rotated bundle needs no restart; a bundle not yet on disk
fails the verification naming the path.

The anchor is one side of the store session. The other is the gateway's node
identity: the session presents the `control-plane:` `cert-file`/`key-file`
pair (`/etc/gatewayd/client.pem`, `client-key.pem`), the same certificate the
telemetry reporter presents, so a store that requires a client certificate
accepts the gateway. `secret-store:` carries no credential of its own; without
the pair a gateway with a `secret-store:` refuses to start
(`secrets.ErrClientIdentityRequired`). The pair is read once at start.

---

## Related documentation

| Concern | Primary doc |
|---------|-------------|
| Bootstrap phases, orchestrator flow and per-MAC config delivery | [`docs/architecture/bootstrap-flow.md`](../../../../docs/architecture/bootstrap-flow.md) |
| ISO build flags + modes | [`docs/installer/iso-building.md`](../../../../docs/installer/iso-building.md) |
| autoinstall.sh priority chain | [`docs/installer/autoinstall.md`](../../../../docs/installer/autoinstall.md) |
| Kernel cmdline parameter reference | [`docs/reference/kernel-cmdline.md`](../../../../docs/reference/kernel-cmdline.md) |
| Templates + overrides | [`docs/device-templates.md`](../../../../docs/device-templates.md) |
| Binary separation (platformd/gatewayd/platform-initrd) | [`docs/daemon/architecture.md`](../../../../docs/daemon/architecture.md) |
