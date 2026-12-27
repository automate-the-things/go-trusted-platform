# Deployment Reference Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> Deployment topologies and node roles; [../daemon/](../daemon/) and [../bootstrap/](../bootstrap/) are normative.

This page describes how the platform is laid out on machines: the topologies, what each node role
runs, how the network lands on hardware, and how each topology is brought up. The design behind it is
in [reference.md](reference.md), [reference-network.md](reference-network.md),
[daemon/architecture.md](../daemon/architecture.md) and [letstrust.net `docs/modes.md`](../p2p/README.md).

---

## Deployment Topology Patterns

The configuration templates for each topology are under
[`configs/platform/templates/`](../../configs/platform/templates/README.md).

| Topology | Templates |
|----------|-----------|
| Single node | `single-node/default.yaml`, `single-node/raspberrypi/rpi4/default.yaml` |
| Dedicated roles (three nodes) | `dedicated/supermicro/x10/`, `dedicated/dell/r640/`, `dedicated/raspberrypi/` (`cm4`, `rpi4`, `rpi5`) |
| High availability | `high-availability/supermicro/x10/`: `cp1`, `cp2`, `cp3`, `compute1`, `compute2`. There is no gateway pair template. |

### 1. Single-Node Deployment

**Use case:** development, testing, proof of concept, edge sites.

One machine is control plane, gateway and compute node.

```
┌─────────────────────────────────┐
│  Single combined node           │
│  (control + gateway + compute)  │
│                                 │
│  • platformd, server mode       │
│  • gatewayd, edge services      │
│  • local pebble storage         │
│  • 1x NIC                       │
└────────────┬────────────────────┘
             │
        ┌────┴────┐
        │         │
    ┌───▼──┐  ┌───▼──┐
    │Device│  │Device│
    │  1   │  │  2   │
    └──────┘  └──────┘
```

`platformctl iso create` with no flags builds media from this profile.

### 2. Three-Node Deployment

**Use case:** small sites, branch offices, and the starting point for a larger deployment.

One control-plane node, one gateway and one compute node. The control plane is not clustered: its
datastore is local, and there is no failover.

```
              ┌──────────────┐
    ISPs ─────┤   edge-01    │
              │   gateway    │
              └──────┬───────┘
                     │ trunk
              ┌──────┴───────┐
              │   Platform   │
              │  switch (L2) │
              └──┬────────┬──┘
           trunk │        │ trunk
        ┌────────┴──┐  ┌──┴─────────┐
        │   cp-01   │  │ compute-01 │
        │  control  │  │  compute   │
        │   plane   │  │            │
        └───────────┘  └────────────┘
```

### 3. High-Availability Cluster

**Use case:** production with fault tolerance.

- Three control-plane nodes, whose QuicBaaS datastore replicates over Raft. A three-node cluster keeps
  its quorum when one node fails.
- Two gateways, which share each zone's `.1` address over VRRP.
- Two or more compute nodes.

Raft is engaged by `join-addresses`, not by the storage backend: each control-plane node lists all
members, shares one `deployment-id`, and sets the three `raft-tls-*-file` keys, because Raft between
peers is always mutual TLS. [cluster/user.md](../cluster/user.md) has the rules.

---

## Node Roles

| Role | `network.role` | Role in `bootstrap.yaml` | Daemons |
|------|----------------|--------------------------|---------|
| Control plane | `control-plane` | `control-plane` | `platformd`, server mode |
| Gateway | `gateway` | `gateway` | `platformd`, client mode, and `gatewayd` |
| Compute | `compute` | `worker` | `platformd`, client mode |

`gatewayd` has its own configuration file, `/etc/gatewayd/config.yaml`. See
[gateway/architecture.md](../gateway/architecture.md).

### Control Plane Nodes

- Run in **server mode**: CA with its ACME server, IAM, KMS, authoritative DNS and QuicBaaS
- Serve the management API over REST, gRPC, QUIC, MCP and a Unix socket
- Addressed on `fabric` (x01, its VTEP) and `control-plane` (x06) only, plus `hypervisor` and `storage` when it hosts VMs or mounts storage; BMC on `management` (x02) — see [Host addressing](reference-network.md#host-addressing)
- `network.role: control-plane`: no forwarding, host firewall drops traffic between interfaces, one platform-VRF address in a Linux VRF

### Gateway Nodes

- Run in **client mode** — auto-enroll with control-plane CA via custom ACME extensions (enroll-01, device-attest-01)
- The only router on the platform tier: `gatewayd` routes the zones that are routed and the overlays, and runs the per-zone flow rules
- Terminate the ISP handoffs on `transit` (x00) and peer BGP upstream
- Filter and translate addresses (firewall and NAT services of `gatewayd`)
- VTEP on `fabric` (x01) for the EVPN/VXLAN overlays; the `gatewayd` configuration names the local VTEP, access port, overlay ASN, route reflector peers and how old a signed attestation verdict may be (`verdict-max-age`, default 15m)
- A bonded trunk to the platform switches (gateway port class); node address `.2`/`.3` on each zone it routes, and the zone gateway `.1`, which is a VRRP address in a pair
- `network.role: gateway`: exempt from the forwarding and host-addressing rules, since it routes and NATs by role

### Compute Nodes

- Run in **client mode** — auto-enroll with control-plane CA via custom ACME extensions (enroll-01, device-attest-01)
- Host workloads: QEMU/KVM virtual machines and Podman containers. A guest VM can have a vTPM 2.0
- Hypervisor trunk: `fabric`, `hypervisor`–`backup` (x01, x03–x08), native `provisioning` (x05); workloads live on overlays
- Addressed on `fabric` (its VTEP), `hypervisor` and, when it mounts storage, `storage` — never on `control-plane`. The platform VRF is the path meant for reaching the control plane; it is not attached to the overlay yet
- `network.role: compute`: no forwarding, host firewall drops traffic between interfaces; workload ports on `br-int`, which never carries the trunk

---

## Network Layout

The network model — environment blocks, zones, addressing, overlays and port classes — is defined in
[reference-network.md](reference-network.md). This section shows how it lands on hardware. Examples
use environment block 4.

### Physical Network Diagram

```
                           INTERNET
               ┌──────────────┴──────────────┐
            ISP A                          ISP B
               │  handoffs on transit (400)   │
   ┌───────────┴──────────────────────────────┴───────────┐
   │        Platform switch pair (vPC/MLAG)               │
   │        pure L2 · no SVIs · MTU 9216                  │
   └──┬──────────┬──────────────┬──────────────┬─────────┘
      │          │              │              │
  ┌───▼───┐  ┌───▼───┐    ┌─────▼─────┐   ┌────▼─────┐
  │edge-01│  │edge-02│    │ cp-01..03 │   │ compute  │   hypervisor trunks:
  │ gw    │  │ gw    │    │           │   │ nodes    │   401, 403–408,
  │ trunk │  │ trunk │    │           │   │          │   native 405
  └───────┘  └───────┘    └───────────┘   └──────────┘
   400, 401, 404–406, 408                 BMCs: access ports on 402

Management (402) leaves the platform only through an external management firewall.
```

### Zones and VLANs (environment 4)

| VLAN | Zone | Subnet | On which ports |
|-----:|------|--------|----------------|
| 400 | transit | 10.4.0.0/24 | gateways only |
| 401 | fabric | 10.4.1.0/24 | gateways, hypervisors |
| 402 | management | 198.51.100.0/24 | BMC access ports, management firewall |
| 403 | hypervisor | 10.4.3.0/24 | hypervisors |
| 404 | quarantine | 10.4.4.0/24 | gateways, hypervisors |
| 405 | provisioning | 192.0.2.0/24 | gateways, hypervisors (native) |
| 406 | control-plane | 10.4.6.0/24 | gateways, hypervisors |
| 407 | storage | 10.4.7.0/24 | hypervisors, storage nodes |
| 408 | backup | 10.4.8.0/24 | gateways, hypervisors |
| — | IPAM pool | 10.4.128.0/17 | overlays, loopbacks, tunnel P2P |

`public` and tenant networks are EVPN/VXLAN overlays, not VLANs. Owner-defined zones take offsets
x09–x99.

The numbers derive from `sdn.environment` (`id: 4`, `base: 10.0.0.0/8`, the deployment's ULA `/48`).
Two subnets are set under `sdn.environment.overrides` instead of the derived ones: management
(offset 2) and provisioning (offset 5). The upper `/17` splits into tunnel
point-to-point links (`10.4.128.0/22`, of which `10.4.128.0/31` is the reserved gateway HA sync
link), loopbacks (`10.4.132.0/22`), service VIPs (`10.4.136.0/21`), platform-VRF hosts
(`10.4.144.0/20`) and the tenant default pools (`10.4.192.0/18`).

### Host addresses (dedicated, environment 4)

| Node | `network.role` | Zone addresses | Platform VRF |
|------|----------------|----------------|--------------|
| edge-01 | `gateway` | `.2` on 400, 401, 404, 405, 406, 408; answers for `.1` | `10.4.144.2/32` |
| cp-01 | `control-plane` | `10.4.1.10` (fabric), `10.4.6.10` (control-plane) | `10.4.144.10/32` |
| compute-01 | `compute` | `10.4.1.20` (fabric), `10.4.3.20` (hypervisor), `10.4.7.20` (storage) | `10.4.144.20/32` |
| BMCs | — | `198.51.100.20`–`198.51.100.22` on management, access ports | — |

The trunk of every node rides the OVS bridge `br-fabric`; workloads attach to `br-int`.

---

## Bootstrap Scenarios

### Barrier Gate

Whatever the topology, `platformd serve` binds no production listener until the storage barrier is
initialized and unsealed. Until then it serves three endpoints and nothing else, on two local
listeners:

| Surface | Bind | Endpoints |
|---------|------|-----------|
| Unix socket | `/run/platformd.sock` | `GET /healthz`, `POST /init`, `POST /unseal` |
| Loopback HTTP | `127.0.0.1:9446` | the same three |

The production transports (REST 8443, gRPC 10443, QUIC 9444 and MCP 9445 by default) start once the
barrier is unsealed. The gate is `invokeBarrierGate` in `pkg/daemon/commands/serve_barrier_gate.go`.

- A load balancer or reverse proxy finds no listener on a node that is still sealed. Health-check
  `/healthz` on the node itself during boot.
- Shamir shares submitted to `POST /unseal` must go through the Unix socket or `127.0.0.1:9446`.

The seal strategies are in [barrier/](../barrier/).

### Single-Node Deployment

1. Build the media:

   ```bash
   platformctl iso create --output myplatform.iso
   ```

2. Boot the machine from it. The installer partitions the disk, installs the signed boot image and
   leaves the disk key in an encrypted container for first boot.
3. On the first boot of the installed system, `platformctl firstboot` seals the disk key to the TPM.
   The init system runs it.
4. Initialize the barrier through the gate.

See [installer/user.md](../installer/user.md).

### Multi-Node Deployment

A three-node deployment and a high-availability cluster are both brought up by one command from the
operator's workstation, driven by one `bootstrap.yaml`:

```bash
platformctl bootstrap run --config bootstrap.yaml --dry-run
platformctl bootstrap run --config bootstrap.yaml
```

The file names the deployer host, the environment, a template for each role, and the nodes:

```yaml
deployer:
  host: 198.51.100.20
  user: <deploy-user>
  ssh_key: <path-to-ssh-private-key>
  known_hosts_path: <path-to-known-hosts>
  container_runtime: docker
  container_image: platform-pxeboot:latest
  data_dir: /srv/pxeboot
  bootstrap_interface: bond0.405
  bootstrap_server_ip: 192.0.2.1
  bootstrap_http_port: 8080

environment:
  id: 4

platform:
  domain: example.com
  internal_domain: example.internal

templates:
  control-plane: control-plane.yaml
  gateway: gateway.yaml
  worker: compute.yaml

nodes:
  - hostname: cp-01
    role: control-plane
    macs: ["00:00:5e:00:53:01"]
    interfaces:
      - name: eth0
        type: static
        ipv4-address: 192.0.2.10/24
  - hostname: edge-01
    role: gateway
    macs: ["00:00:5e:00:53:02"]
  - hostname: compute-01
    role: worker
    macs: ["00:00:5e:00:53:03"]
```

A control-plane node needs a static IPv4 address in the file. For high availability, list three
control-plane nodes and two gateways, and give each control-plane node its own cluster settings. A
complete example is
[`configs/bootstrap/pi-netboot.example.yaml`](../../configs/bootstrap/pi-netboot.example.yaml).

The run goes through these phases:

| Phase | What happens |
|-------|--------------|
| 0 | Discover the nodes and their MAC addresses, through the BMC where there is one |
| 1 | Configure the switch, when the file has a `switch:` section |
| 2 | Deploy the bootstrap container on the deployer host: DHCP, TFTP, HTTP, and SMB for virtual media |
| 3 | Install and boot the control-plane nodes |
| 4 | Seed device templates and one profile per node on the control plane |
| 5 | Install and boot the gateways and compute nodes, which enroll with the control plane |
| 6 | Enroll the BMCs of nodes that set `bmc_enroll: true`; a failure is a warning |
| 7 | Check the health of the control plane, then remove the bootstrap container |

See [bootstrap/architecture.md](../bootstrap/architecture.md), [bootstrap/user.md](../bootstrap/user.md)
and [bootstrap-flow.md](bootstrap-flow.md).

---

## Hardware

- **Every node:** a writable, non-removable disk; the unattended installer skips disks under 8 GB. A
  TPM 2.0 for sealing the disk key and for device identity.
- **Gateway:** an interface for each ISP handoff beside the trunk to the platform switches.
- **Compute:** hardware virtualization for KVM guests.
- **Switches:** VLANs, jumbo frames (MTU 9216), and vPC or MLAG for a redundant pair. Regulated
  deployments use switches dedicated to the platform; see
  [Compliance](reference-network.md#compliance).
- **BMC:** optional. A node without one is installed by network boot and observed, not driven.

Size processors, memory and storage for the workloads. The platform sets no minimum beyond the disk.

---

## Security Tiers

The TPM a node has decides how much its identity and its measurements prove.

| Tier | Root of trust | Disk encryption | Use |
|------|---------------|-----------------|-----|
| 1 | Hardware TPM 2.0, with Secure Boot | LUKS key sealed to the TPM's PCRs | Production |
| 2 | vTPM of a virtual machine | LUKS key sealed to the vTPM's PCRs | Test and development VMs. The hypervisor host can read the vTPM's state, so its quotes prove no more than the host does |
| 3 | None | LUKS with a passphrase, or none | Labs. The node cannot attest its boot state |

The installer settings behind the tiers are `secure-boot.enabled`, `enable-tpm-sealing` and
`seal-pcrs`; see [installer/engineering.md](../installer/engineering.md#7-configuration).

---

## Deployment Checklist

**Before any deployment**

- [ ] Choose the environment block, address base and ULA `/48`
- [ ] Choose the template for each role and write the node overrides

**Before a multi-node deployment**

- [ ] Configure the switches: allowed VLANs for each [port class](reference-network.md#switch-port-model), MTU 9216, no SVIs
- [ ] Write `bootstrap.yaml` with the MAC addresses of every node, and pin the deployer host's SSH key in `known_hosts_path`
- [ ] Check the plan with `platformctl bootstrap run --config bootstrap.yaml --dry-run`

**After the run**

- [ ] The barrier of every control-plane node is initialized and unsealed
- [ ] Gateways and compute nodes hold certificates from the control-plane CA
- [ ] Traffic between zones is denied except on the paths the zone policy allows
- [ ] DNS resolves from every node

**High availability**

- [ ] The cluster keeps serving with one control-plane node stopped, and the node rejoins
- [ ] The zone gateway addresses move to the second gateway when the first is stopped

---

## Related Documentation

- [Reference Network](reference-network.md): zones, addressing, port classes
- [Reference Architecture](reference.md)
- [Bootstrap Flow](bootstrap-flow.md)
- [Device Templates](../device-templates.md)
- [Cluster](../cluster/user.md)
- [Gateway](../gateway/architecture.md)
