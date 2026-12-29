# Bootstrap Flow — End-to-End Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> The end-to-end bootstrap path across BMC, installer, firstboot and daemon; [../bootstrap/](../bootstrap/) is normative.

Master reference for how `platformctl bootstrap run` produces a working
Trusted Platform deployment — from BMC discovery through
the network or virtual-media install to `platformd` serving requests.

**Audience:** operators deploying real hardware, and developers modifying
`pkg/bootstrap/`, `pkg/iso/`, `pkg/ipxe/`, or `pkg/cli/commands/iso/`.

**Scope:**
- Single-node deployment (CP + GW collocated)
- 3-node dedicated deployment (CP, GW, compute on separate boxes)
- HA cluster (documented at a high level; see `deployment-reference.md` §3)

**Not in scope:**
- Post-bootstrap re-provisioning — see `docs/provisioning/config-delivery.md`
- Production ACME renewal / certificate lifecycle — see `docs/ca/acme.md`
- Factory reset — see `docs/installer/factory-reset.md`

---

## 1. Process-Level Architecture

Trusted Platform uses a **two-daemon sidecar model** on every deployment
topology. Control-plane services and data-plane services run in separate
processes even when collocated on a single box.

```
┌─────────────────────────────────────────────────────────────────┐
│ Any node running Trusted Platform services                       │
│                                                                  │
│  ┌──────────────────────┐      ┌────────────────────────┐       │
│  │  platformd           │      │  gatewayd              │       │
│  │  (control plane)     │      │  (data plane)          │       │
│  │                      │      │                        │       │
│  │  Host services:      │      │  BGP, DHCP server      │       │
│  │   • TPM/vTPM         │      │  Firewall, NAT         │       │
│  │   • QEMU/KVM         │      │  Load-balancer         │       │
│  │   • LUKS             │      │  Tunnels (GRE/VXLAN)   │       │
│  │                      │      │  Edge onboarding       │       │
│  │  Services:           │      │  Overlay (EVPN)        │       │
│  │   • CA, ACME         │      │  OVS bridge (own       │       │
│  │   • DNS authoritative│      │   OVSDB connection)    │       │
│  │   • IAM, KMS         │      │                        │       │
│  │   • QuicBaaS         │      │  metrics               │       │
│  │   • REST 8443        │      │   127.0.0.1:9169       │       │
│  │   • gRPC 10443       │      │                        │       │
│  │   • QUIC 9444        │      │                        │       │
│  │   • MCP 9445         │      │                        │       │
│  │   • Unix /run/       │      │                        │       │
│  │     platformd.sock   │      │                        │       │
│  └──────────────────────┘      └────────────────────────┘       │
└─────────────────────────────────────────────────────────────────┘
```

**Privilege boundary**: `platformd` is one process and runs as the user its
service definition names (`root`: it needs the TPM, OVS and network
namespaces); it never changes its own credentials.
`gatewayd` owns its OVS bridge through its own OVSDB connection, and can
run sections in privilege-dropped child processes
(`gatewayd service run <process>`, `pkg/sdn/gateway/process/`).

See [`../daemon/`](../daemon/) and [`../gateway/architecture.md`](../gateway/architecture.md)
for the full process model.

### Why not one process?

| Concern | One process | Two processes (current) |
|---------|-------------|-------------------------|
| Privilege surface | Combined caps (TPM + network) | Smallest caps per daemon |
| Failure isolation | BGP crash kills CA | BGP crash leaves CA up |
| Scale-out to dedicated GW node | Requires splitting the process | Configuration and service change |
| Operational parity single-node ↔ 3-node | Two code paths | Same binaries, same code paths |
| IPC overhead | 0 | Unix socket `/run/platformd.sock` |

---

## 2. Deployment Topologies

### 2.1 Single-node (default for `platformctl iso create` with no flags)

```
┌─────────────────────────────────────────────────────┐
│  trusted-platform.local                             │
│                                                     │
│   platformd (server) + gatewayd                     │
│   ├── eth0  (DHCP from upstream ISP/router)         │
│   ├── br-fabric (OVS: every zone, host-local)       │
│   └── br-int    (OVS: VMs and pods)                 │
│                                                     │
│   OpenRC services (written at first boot)           │
│     ├── /etc/init.d/platformd                       │
│     └── /etc/init.d/gatewayd                        │
└─────────────────────────────────────────────────────┘

Default template: configs/platform/templates/single-node/default.yaml
```

When `PLATFORM_CONFIG_DIR` is set, the default template is read from
`templates/single-node/default.yaml` below it. A missing file is an error.

### 2.2 3-node dedicated

```
                    Internet
                      │
                 Core Router / Switch
                      │
      ┌───────────────┼───────────────┐
      │               │               │
   ┌──▼─────┐    ┌────▼───┐      ┌────▼─────┐
   │edge-01 │    │ cp-01  │      │compute-01│
   │        │    │        │      │          │
   │ptfmd   │    │ ptfmd  │      │  ptfmd   │
   │gtwyd   │    │ (SRV)  │      │ (CLIENT) │
   │(CLNT)  │    │        │      │          │
   └────────┘    └────────┘      └──────────┘
```

- cp-01 (SERVER): CA, ACME, DNS authoritative, IAM, KMS, QuicBaaS
- edge-01 (CLIENT): platformd client + gatewayd (BGP, DHCP, NAT, firewall)
- compute-01 (CLIENT): platformd client + QEMU/KVM workloads

Templates: `configs/platform/templates/dedicated/<vendor>/<model>/{control-plane,gateway,compute}.yaml`.
Not every model has a file for all three roles.

### 2.3 HA cluster (3 CP + 2 GW + N compute)

High-level — see `deployment-reference.md` §3.

---

## 3. Install-Time Config Resolution

The platform ISO takes its device config from the first source that has
one: a dynamic fetch, then the config baked into the ISO, then the
installer's own defaults.

```
                       ISO boots on node
                              │
                              ▼
        ┌─────────────────────────────────────────┐
        │ Kernel cmdline has platform_config=URL? │
        └───────────┬─────────────────┬───────────┘
                    │ yes             │ no
                    ▼                 │
    ┌───────────────────────────┐     │
    │ PRIO 1: dynamic fetch     │     │
    │   For each local MAC:     │     │
    │   GET <URL>/<mac-dashed>/ │     │
    │       installer.yaml      │     │
    │   2xx → use body          │     │
    │   non-2xx → fall through  │     │
    └────────┬──────────────────┘     │
             │ fail                   │
             ▼                        ▼
    ┌─────────────────────────────────────┐
    │ PRIO 1b: per-MAC fetch from the     │
    │   config server derived from the    │
    │   platform_debug_sink parameter     │
    └─────────┬───────────────────────────┘
              │ absent or fail
              ▼
    ┌─────────────────────────────────────┐
    │ PRIO 2: baked                       │
    │   /media/cdrom/configs/             │
    │     installer.yaml exists?          │
    │   use it                            │
    └─────────┬───────────────────────────┘
              │ absent
              ▼
    ┌─────────────────────────────────────┐
    │ PRIO 3: installer defaults          │
    │   log it and install without a      │
    │   config file                       │
    └─────────────────────────────────────┘
```

A missing config does not stop the installation. When the
installation fails, the installer uploads its log and powers the node off. The
node does not reboot.

**Hostname resolution runs independently** (even when PRIO 2 wins the
config race):

```
PRIO -1: GET /config/mac/<mac>/hostname   (deployment container)
PRIO  0: platform_hostname=X kernel cmdline
PRIO  1: os.hostname in the installer.yaml baked into the ISO
PRIO  2: Alpine live-env `hostname` command (fallback)
```

When the result is empty or a placeholder such as `localhost` or `alpine`, the
installer uses `trusted-platform`.

Having hostname as a separate fetch lets a **shared ISO** serve CP
and GW installs simultaneously: each node gets its role's full config
AND its per-node hostname, both keyed by MAC.

---

## 4. `platformctl iso create` Modes

```
                    platformctl iso create
                             │
      ┌──────────────────────┼──────────────────────┐
      │                      │                      │
      ▼                      ▼                      ▼
  (no flags)           --platform-config X       --config-server URL
                       [--overrides Y]           [--platform-config X]
                                                 [--overrides Y]
      │                      │                      │
      ▼                      ▼                      ▼
  Use default           Merge X + Y            Dynamic fetch at boot
  single-node           Bake result            Kernel cmdline:
  template,             into ISO                 platform_config=<URL>
  bake into ISO                                If X also provided:
                                                bake as PRIO 2 fallback
```

| Mode | When to use |
|------|-------------|
| **Default baked** | Single-node deployments, offline labs, no per-node settings |
| **Custom baked** | Multi-node where each role gets its own pre-built ISO |
| **Dynamic** | Multi-node where one shared ISO installs all roles (CP + GW + compute) via MAC keying |
| **Hybrid** | Dynamic preferred + baked as safety net if the config server is unreachable |

### The factory image is the baked mode without a live installer

`platformctl diskimage create` (`pkg/diskimage`, [docs/factory-image/](../factory-image/))
stages the same media `iso create` does (`(*iso.Customizer).StageMedia` in `pkg/iso`: prefetched
apks for the target architecture, the platform binaries, the merged
platform config, Secure Boot keys, CA bundle) and then runs Phase A itself,
on the build host, inside an arm64 container against a loop-mounted image
(`installer.Config.Target = image`). The config delivery is therefore
**default baked** or **custom baked** only — there is no live installer on
the device to fetch a dynamic config — and the device's first boot is the
unchanged Phase B (platform-initrd unlock, firstboot provisioning and
sealing, platformd). The Raspberry Pi is the first target; the QEMU virt
stand-in exists so the chain is tested without the hardware.

### Diskless image boot is the stateless sibling of the factory image

The diskless image path reuses the media pipeline but serves the root over the
boot server instead of writing it to local block storage. A media set built
with `diskimage netboot --diskless` carries a squashfs of the installed root,
a separate dm-verity hash tree, and a manifest of the root hash, salt and
sizes signed with the Secure Boot DB key. Diskless is chosen per node:
`boot_model: diskless` in `bootstrap.yaml` reaches the container manifest, and
only that node's device script adds `platform_boot_model=diskless`. The root
hash is never served as mutable metadata or taken from a command line the
network supplies: the installer verifies the signed manifest against the
platform's DB certificate, read from the firmware's enrolled `db` or, with
`resign-mode: remote`, from the control plane's KMS, never from the install
media. It then writes `platform_roothash=` (not systemd's `roothash=`, which
dracut's systemd-veritysetup generator would also act on), the salt, the sizes
and `platform_rootfs_url=` / `platform_verity_url=` into the UKI command line
it signs, so Secure Boot and measured boot bind the fetched root to the
verified UKI.

During early boot the dracut hooks read `platform_boot_model=diskless` from the
signed command line and take the diskless branch: they wait on and unlock no
local root, bring the network up, and run `platform-initrd boot --diskless`. A
disk node's command line carries no diskless parameter and its hooks unlock
LUKS. `platform-initrd` fetches both files into bounded
tmpfs, opens the root as a device-mapper verity table with the signed root
hash and pinned parameters, mounts the squashfs read-only, and overlays it
with tmpfs at `/sysroot`. The hook then writes the node's own hostname,
resolver and interface settings into that overlay, because every node of a
media set boots the same root. dm-verity checks every block as it is read, so a
substituted image panics the node at the squashfs mount instead of booting.
After `switch_root` the node is stateless. There is no LUKS root to seal, so
the `tpm-firstboot-seal` service exits before its LUKS lookup. `platformd` reads the boot model from the
kernel command line and decides provisioning from the TPM alone: a TPM holding
the EK, SSRK, Platform SRK, IAK and IDevID at their persistent handles is
adopted untouched on every boot, and one that holds none of them runs first
provisioning once. A TPM that holds only some of them, or another kind of key at
one of the handles, stops startup: `platformd` does not clear it
([docs/tpm/architecture.md §4d](../tpm/architecture.md)).
On every later boot the identity certificates are gone with the tmpfs, so
`platformd` fetches them back from the control plane rather than re-mint them.
It presents its recorded IDevID over mTLS with the TPM-resident key and
answers an IAK quote bound to that TLS connection. The control plane runs the
device quote verifier and returns that device's IDevID chain, IAK
certificate, the platform CA bundle and its profile
([docs/device/api.md §4.6](../device/api.md)). Any refusal stops startup at
`ErrDisklessIdentityUnavailable`.

---

## 5. End-to-End Bootstrap Sequence (multi-node, dynamic)

`platformctl bootstrap run` runs on the operator's machine. It drives the
deployment container over SSH and each node's BMC over Redfish or IPMI. The
container shares the ISO over SMB and serves per-node files over HTTP on port
8080.

| Phase | Name | What it does |
|-------|------|--------------|
| 0 | Discovery | Reads MAC addresses and hardware identity from each BMC |
| 1 | Switch | Configures the switch |
| 2 | Deploy container | Starts the container on the deployer host |
| 3 | Control plane | Stages the control-plane config, installs the node and waits until it is healthy |
| 4 | Seed | Sends one device template per role and one profile per node to the control plane |
| 5 | Nodes | Installs the gateway and compute nodes |
| 6 | BMC enrollment | `POST /api/v1/bmc/{id}/enroll` for each node with `bmc_enroll`; a failure is logged and does not stop the run |
| 7 | Teardown | Checks that the control plane is healthy, then removes the container |

Teardown is skipped when the control-plane health check fails, so the
container stays available. With `boot_node: true` under `deployer` the
container also stays, and keeps serving boot files.

Phase 1 runs only when `bootstrap.yaml` has a `switch` section. In phases 3
and 5 the nodes of a phase install at the same time, and a node with
`skip_install: true` is not installed.

`boot_method` on a node is `pxe` (the default) or `virtual-media`. `role` is
`control-plane`, `gateway` or `worker`; this page calls a `worker` a compute
node.

With `pxe` the node boots from the container over the network, and no ISO is
mounted. With `virtual-media` phases 3 and 5 boot a node like this:

```
Operator machine              Deployment container         Target node / BMC
      │                               │                            │
      │ stage ISO on the SMB share    │                            │
      │──────────────────────────────▶│                            │
      │ stage files for every MAC     │                            │
      │──────────────────────────────▶│                            │
      │ mount ISO, one-shot CD boot, power cycle                   │
      │───────────────────────────────────────────────────────────▶│
      │                               │ GET installer.yaml         │
      │                               │ GET hostname               │
      │                               │◀───────────────────────────│
      │                               │              partition, LUKS2,
      │                               │              install signed UKI
      │                               │ PUT install.log            │
      │                               │◀───────────────────────────│
      │ wait for install.log          │                            │
      │──────────────────────────────▶│                 power off  │
      │ unmount ISO, boot from disk, power on                      │
      │───────────────────────────────────────────────────────────▶│
      │                               │          first boot: provision
      │                               │          the TPM, seal the keys,
      │                               │          start platformd
      │                               │ registration.json          │
      │                               │◀───────────────────────────│
      │ poll https://<node>/api/v1/status until it answers         │
      │───────────────────────────────────────────────────────────▶│
```

When no install log arrives within 15 minutes, a virtual-media boot is tried
again, up to three attempts in all.

The per-MAC files are `/config/mac/<mac>/installer.yaml` and
`/config/mac/<mac>/hostname`. Gateway and compute nodes also get
`ca-bundle.pem` and `bootstrap-spki-pin`. The install log goes to
`/installs/mac/<mac>/install.log`.

The node also uploads `registration.json` below `/installs/<hostname>/` and
`/installs/mac/<mac>/`. When the file
gives an address, the poll goes to that address. The file is not proof of
health: only an HTTPS 200 from the node is.

The phase names are constants in `pkg/bootstrap/orchestrator.go`. See also
[`../bootstrap/architecture.md`](../bootstrap/architecture.md).

---

## 6. Per-MAC Keying — Why One ISO Serves All Roles

A shared ISO works for CP + GW + compute installs because **config is
keyed by MAC, not by hostname**. The orchestrator publishes each node's
merged config under every MAC address that node owns (YAML-declared
plus BMC-discovered):

```
bootstrap.yaml:                     HTTP server state once staged:
──────────────                      ──────────────────────────────────
nodes:                              /config/mac/aa-bb-cc-11-22-33/
  - hostname: cp-01                   installer.yaml  (CP config)
    role: control-plane               hostname        ("cp-01")
    macs: [aa:bb:cc:11:22:33]       /config/mac/aa-bb-cc-11-22-44/
    overrides_file:                   installer.yaml  (CP config)
      cp-01.control-plane.yaml        hostname        ("cp-01")
                                    (all MACs of cp-01 map to same config)
  - hostname: edge-01
    role: gateway                   /config/mac/dd-ee-ff-44-55-66/
    macs: [dd:ee:ff:44:55:66]         installer.yaml  (GW config)
    overrides_file:                   hostname        ("edge-01")
      edge-01.gateway.yaml          /config/mac/dd-ee-ff-44-55-77/
                                      installer.yaml  (GW config)
                                      hostname        ("edge-01")
```

At install, `autoinstall.sh` goes through the interfaces whose name starts
with `eth` or `en`, tries each MAC against the config server, and the first
MAC that matches wins. The MAC that matches need not belong to the interface
that carries the request. When `eth0` has no IPv4 address, the installer first
runs DHCP on it.

---

## 7. Dynamic Config URL Shape

`buildDynamicConfigParams` in `pkg/iso/customize.go` bakes the value of
`--config-server` into the kernel command line:

```
platform_config=http://<deployer>:8080/config/mac
```

With `--config-server` it also adds `bootstrap_strategy`, `bootstrap_dns`,
`bootstrap_noise_key` and `bootstrap_spki_pin`, each only when the build sets
it.

At install time, `autoinstall.sh` appends the MAC and file name:

```
http://<deployer>:8080/config/mac/<mac-dashed>/installer.yaml
```

When that request gives no config, it tries the older query form
`http://<deployer>:8080/config/mac?mac=<mac-colons>` before it goes on to the
next interface. An empty body, or one that starts with `<`, counts as no
config.

The hostname is read from `/config/mac/<mac-dashed>/hostname` on the host
that `platform_debug_sink` names. Without that parameter the installer tries
port 8080 on the DHCP server and then on the default gateway.

`<mac-dashed>` is lowercase `aa-bb-cc-dd-ee-ff` (colons and
uppercase both rejected by the server).

The HTTP server is `pkg/ipxe/http_server.go`; endpoint handlers are
documented in `docs/ipxe/architecture.md`.

---

## 8. Boundary: Bootstrap vs Post-Bootstrap Config Delivery

Bootstrap-time config delivery (this doc) differs from production
post-bootstrap config delivery (`docs/provisioning/config-delivery.md`):

| Aspect | Bootstrap-time | Post-bootstrap (production) |
|--------|----------------|------------------------------|
| Runs on | Pxeboot container on deployer host | Installed `platformd` on control plane |
| Network | Private deployer network | Public or private management network |
| TLS | Plain HTTP (private net) | Verified HTTPS |
| Trust establishment | None — deployer trusts operator | `platformctl bootstrap trust` with DANE, Noise, SPKI or an embedded CA |
| Authentication | None | EAB (External Account Binding) credential + nonce |
| Config source | Template + overrides merged by orchestrator | `platformd` device-profile store |
| Device identification | MAC address | TPM EK serial → MAC → prefix match |
| Failure mode | Falls back to the baked config, then to installer defaults | A device whose EAB credential does not name its own profile is refused. With no EAB service or no profile service wired, an unmatched device gets a pending session and a provisioning URL for the operator |

The two flows are independent code paths.

---

## 9. Source-of-Truth Pointers

| Concern | File | Doc |
|---------|------|-----|
| Orchestrator phases | `pkg/bootstrap/orchestrator.go` | `docs/bootstrap/architecture.md` (Data flow) |
| Template merge | `pkg/config.DeepMergeYAMLFiles` | `docs/device-templates.md` |
| Per-MAC publishing | `pkg/bootstrap/virtual_media.go::stagePerMACConfig` | `docs/bootstrap/architecture.md` (Data flow) |
| HTTP config server | `pkg/ipxe/http_server.go` | `docs/ipxe/architecture.md` |
| ISO build (baked mode) | `pkg/iso/customize.go`, `pkg/cli/commands/iso/create.go` | `docs/installer/iso-building.md` |
| autoinstall priority chain | `pkg/iso/customize.go` (embedded shell) | `docs/installer/autoinstall.md` |
| Kernel cmdline params | `pkg/iso/customize.go::buildDynamicConfigParams` | `docs/reference/kernel-cmdline.md` |
| cmdline → trust: YAML mapping | `pkg/trust/config.go` (`allowedStrategies`, `Config.Validate`), `pkg/iso/customize.go` (`fetch_orchestrator_spki_pin`) | `docs/reference/kernel-cmdline.md` §3a |
| BMC enrollment (Phase 6) | `pkg/bootstrap/orchestrator.go` | `docs/bmc/engineering.md` §3.3 |
| Single-node template | `configs/platform/templates/single-node/default.yaml` | `configs/platform/templates/single-node/README.md`, `docs/device-templates.md` |
| Dedicated templates | `configs/platform/templates/dedicated/<vendor>/<model>/` | `configs/platform/templates/dedicated/README.md`, `docs/device-templates.md` |
| OVS bond creation (native OVSDB) | `pkg/app/sdn.go::initOVSBonds`, `pkg/sdn/ovs/port.go::AddBond` | `configs/platform/templates/dedicated/README.md` §Network Architecture |
| DNS via local dnsmasq → CP:9053 | `pkg/installer/alpine.go::configureDNSWithDnsmasq` | `configs/platform/templates/dedicated/README.md` §DNS Resolution |
