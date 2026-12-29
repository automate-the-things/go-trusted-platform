# Single-Node Deployment Profile

The whole platform on one host. `default.yaml` is the **default** template
when `platformctl iso create` is invoked with no flags.

## What the template sets up

- `platformd` in server mode with CA, ACME, authoritative DNS, IAM, KMS and
  QuicBaaS standalone (`file` storage, no Raft)
- the standalone topology of the reference network
  (`docs/architecture/reference-network.md`): environment 18, every zone on
  one host-local OVS bridge `br-fabric` with no physical trunk, and
  workloads on the integration bridge `br-int`, with the platformd gateway
  controller enabled (`sdn.gateway.enabled: true`)
- `eth0` as the only NIC (DHCP from the upstream router); the box takes
  `network.role: gateway`, so it holds the zone gateway addresses itself
- no DHCP for workloads

`default.yaml` does not run `gatewayd`. The installer sets up the `gatewayd`
service only when the platform configuration has a top-level `gateway:` section
with `enabled: true`, and this template has none. To run it, add that section in
an override file, and give `gatewayd` its own configuration file,
`/etc/gatewayd/config.yaml`. It reads the sections `gateway`, `proxy`, `trust`,
`secret-store`, `sdn`, `control-plane`, `metrics` and `process`, and the key
`platform-ca-file`. The x10
[`gateway.yaml`](../dedicated/supermicro/x10/gateway.yaml) and
[`gatewayd.yaml`](../dedicated/supermicro/x10/gatewayd.yaml) show their shape.

See `docs/architecture/deployment-reference.md` §1 for the topology
this template implements.

## Standalone control plane (`standalone-cp.example.yaml`)

`standalone-cp.example.yaml` runs `platformd` standalone as the control
plane on a host that already runs its own network: edge-01, the VLAN 1805
boot node (`bond0.1805`, `192.0.2.1`), serves Raspberry Pi workers in the
rack. The bootstrap config that names it is
`configs/bootstrap/pi-netboot.example.yaml` (`templates.control-plane`).

It is `default.yaml` made plan-free:

- `network:` carries only `dns`. No role, forwarding, platform VRF,
  interfaces, bridges, bonds or VLANs: platformd configures no host
  network, and the gateway configuration keeps owning edge-01's.
- `sdn.enabled: false`, so no reference-network plan is built and
  `NetworkConfig.Validate` runs with none. A role, platform VRF, bond VLAN
  or zone VLAN added here is refused at load (`ErrNetworkPlanRequired`).
- Every listener is on `192.0.2.1`: the public webservice serves TLS only
  (`port: 0`, since `:8080` is the boot node's HTTP server), the internal
  webservice binds `192.0.2.1`, and a `daemon:` section binds gRPC and QUIC
  there (REST belongs to the public webservice, MCP stays on loopback).
- `dns.private-ipv4: 192.0.2.1`, so `cp.<internal-zone>` and the records
  webservices register answer with the address the Pis reach, not the
  host's default-route address.
- Every secret is a `kms://` reference; nothing installs the host, so
  factory reset is off.

`pkg/app` loads it through platformd's strict check and decode
(`TestStandaloneCPTemplate`).

## Use Cases

- Development and demo environments
- Edge deployments where a single box is the only option
- Small-footprint reference architectures
- First-install for labs before promoting to `dedicated/` or `high-availability/`

## Usage

### Default (no flags)

```bash
platformctl iso create
```

Produces `trusted-alpine-<version>-<arch>.iso` with this template
baked in. With `--fips` the name ends in `-fips.iso`.

### With site-specific overrides

```bash
platformctl iso create \
  --platform-config configs/platform/templates/single-node/default.yaml \
  --overrides /path/to/my-site.yaml
```

Common overrides: `os.hostname`, `domain`, `network.interfaces[].name`,
`sdn.environment` (environment number, your own ULA /48, and the example
`overrides` that put the management and provisioning zones on documentation
ranges),
`webservices[].certificate.sans`, `tpm.idevid.serial`.

## Process Model

The installed host runs Alpine with OpenRC.

| OpenRC service | Binary | Installed | Role |
|----------------|--------|-----------|------|
| `platformd` | `platformd` | Always | Control plane: CA, ACME, DNS, IAM, KMS, host OVS bridges |
| `gatewayd` | `gatewayd serve` | Only with `gateway.enabled: true`; starts after `platformd` | Data plane: the gateway services its `sdn:` section configures |

When both run on one host, `platformd` reaches the gateway datapath over the
Unix socket named in `sdn.gateway.datapath-socket`. See
`docs/gateway/architecture.md` and `docs/architecture/bootstrap-flow.md` §1.

## Time Synchronization (ntp)

The single-node template ships an `ntp:` section in `mode: both`: it
consumes public time from `pool.ntp.org` and serves the environment's
`198.18.0.0/16` with NTS enabled, falling back to the local
clock at stratum 10 when no upstream is reachable.

Time is a trust primitive — TPM attestation freshness, ACME issuance,
DANE/DNSSEC signature windows and JWT validity all depend on it — so
the startup gate blocks bring-up for up to 120s after network setup and
before TPM/CA initialization. On timeout the node boots with the `ntp`
health component flagged `time-unsynced` rather than silently running
on a wrong clock. `rtc.write-back` persists the corrected time to the
hardware clock so the next cold boot starts sane.

chrony is installed as a mandatory package and managed by platformd;
removing the `ntp:` section entirely makes platformd leave it alone.

Full schema: `docs/device-templates.md` (Time Synchronization).
API surface: `docs/ntp/api.md`.

## BMC Trust Chain (trust.bmc)

The single-node template ships a `trust.bmc` scope that configures the TLS
trust chain used when the platform connects to its own BMC (Redfish HTTPS,
IPMI-over-TLS). The node serves its own public DNS on
`127.0.0.1:8053`, which is used for DANE TLSA lookups.

```yaml
trust:
  bmc:
    strategies: [dane, spki, tofu, ca-file]
    dane:
      dns-server: "127.0.0.1:8053"
```

`tofu` (trust on first use) records the public-key hash (SPKI) of the
certificate the BMC presents at the first contact, and later connections must
match it. Once BMC enrollment is complete and DANE TLSA records for
`_443._tcp.<hostname>-bmc.<internal-zone>` are live, drop `tofu` from the chain
in your override file:

```yaml
trust:
  bmc:
    strategies: [dane, spki, ca-file]
```

See [`docs/device-templates.md`](../../../../docs/device-templates.md#bmc-trust-chain-trustbmc)
for full chain semantics.

## Promoting to Multi-Node

To scale out to dedicated 3-node:

1. Install a second (gateway) + third (compute) box using the
   `dedicated/` role-specific templates.
2. If the original host runs `gatewayd`, stop it and remove it from its
   runlevel (`rc-service gatewayd stop`, `rc-update del gatewayd`).

The original host keeps `network.role: gateway` and its zone gateway addresses
until it is reinstalled from the `dedicated/` control-plane template.

See [dedicated/README.md](../dedicated/README.md) for the 3-node flow.
