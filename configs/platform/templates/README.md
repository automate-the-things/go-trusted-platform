# Platform Hardware Templates

Reusable device configuration templates, organized by
deployment profile and hardware platform.

For full documentation, see [docs/device-templates.md](../../../docs/device-templates.md).

## Deployment Profiles

| Profile | Layout | Status |
|---------|--------|--------|
| [dedicated/](./dedicated/) | 3 dedicated nodes: 1 control-plane, 1 gateway, 1 compute | Supermicro X10 and Dell R640: all three roles. Raspberry Pi: the roles each board supports, see [dedicated/raspberrypi/](./dedicated/raspberrypi/README.md) |
| [single-node/](./single-node/) | Control-plane + gateway + compute colocated on a single node | Default ISO template, a standalone control-plane example, and a Raspberry Pi factory image under [single-node/raspberrypi/](./single-node/raspberrypi/) |
| [high-availability/](./high-availability/) | 3 control-plane, 2 gateway, 2 compute (HA Raft cluster) | Supermicro X10 control plane (`cp1`..`cp3`) and compute pair (`compute1`, `compute2`); there is no gateway template |

## Network Model

Every template follows the reference network
([docs/architecture/reference-network.md](../../../docs/architecture/reference-network.md))
on environment 18 over the `198.0.0.0/8` base. That gives the environment
`198.18.0.0/16`, which lies inside the RFC 2544 benchmarking range
(`198.18.0.0/15`), so the examples use no routable address there.
`sdn.environment` numbers every
zone, `network.role` decides which zones a host holds addresses on, the
physical trunk rides `br-fabric` and workloads attach to `br-int`. The
addresses in the templates are examples; a site sets its own environment and
ULA. The templates also override two zones under `sdn.environment.overrides`:
management is `198.51.100.0/24` and provisioning is `192.0.2.0/24`, both
documentation ranges. Replace them, or remove them to use the subnets the
environment number gives. `standalone-cp.example.yaml` has no `sdn.environment`,
because it builds no network.

## Directory Structure

```
configs/platform/templates/
  dedicated/            # one role per node
    supermicro/
      x10/              # Supermicro X10-family boards (X10SDV-TP8F, etc.)
        control-plane.yaml
        gateway.yaml
        gatewayd.yaml   # /etc/gatewayd/config.yaml for the gateway
        compute.yaml
    dell/
      r640/             # Dell PowerEdge R640 (untested)
        control-plane.yaml
        gateway.yaml
        compute.yaml
    raspberrypi/        # Factory SD-card image (diskimage create --target rpi --role <role>)
      cm4/
        control-plane.yaml
        desk-overrides.yaml
      rpi4/
        control-plane.yaml
        gateway.yaml
        gatewayd.yaml   # /etc/gatewayd/config.yaml for the gateway
        compute.yaml
      rpi5/             # experimental
        control-plane.yaml
        compute.yaml
  single-node/          # Colocated all-in-one: the default ISO template
    default.yaml
    standalone-cp.example.yaml   # platformd alone on a host that runs its own network
    raspberrypi/        # Factory SD-card image (platformctl diskimage create --target rpi)
      rpi4/
        default.yaml
  high-availability/    # HA cluster: three-node control plane and compute pair
    supermicro/
      x10/
        cp1/control-plane.yaml   # Raft member 1
        cp2/control-plane.yaml   # Raft member 2
        cp3/control-plane.yaml   # Raft member 3
        compute1/compute.yaml    # compute node 1
        compute2/compute.yaml    # compute node 2
```

## Quick Start

### Deploy directly from a template

```bash
platformctl iso create \
  --platform-config configs/platform/templates/dedicated/supermicro/x10/control-plane.yaml
```

### Deploy with site-specific overrides

```bash
platformctl iso create \
  --platform-config configs/platform/templates/dedicated/supermicro/x10/control-plane.yaml \
  --overrides /path/to/my-overrides.yaml
```

Override files use the same YAML structure but only include fields to change.

## Supported Platforms

| Vendor | Model Family | Profile | Status |
|--------|--------------|---------|--------|
| Supermicro | X10 (X10SDV-TP8F, etc.) | dedicated | Reference board |
| Supermicro | X10 (X10SDV-TP8F, etc.) | high-availability, control-plane (`cp1`..`cp3`) and compute (`compute1`, `compute2`) roles | Templates load and validate as one three-member Raft cluster; no gateway template |
| Dell | PowerEdge R640 | dedicated | Untested |
| Raspberry Pi | 4 Model B (`rpi4`; SLB9670 TPM HAT on SPI0 CE1) | single-node, factory SD-card image | Boots on the QEMU virt stand-in; hardware validation per [docs/factory-image/user.md](../../../docs/factory-image/user.md) |
| Raspberry Pi | 4 Model B (`rpi4`) | dedicated, control-plane, gateway and compute roles ([dedicated/raspberrypi/](./dedicated/raspberrypi/README.md)) | Templates load and validate; not validated on hardware |
| Raspberry Pi | Compute Module 4 (`cm4`) | dedicated, control-plane role ([dedicated/raspberrypi/](./dedicated/raspberrypi/README.md)) | Template loads and validates; not validated on hardware |
| Raspberry Pi | 5 (`rpi5`) | dedicated, control-plane and compute roles ([dedicated/raspberrypi/](./dedicated/raspberrypi/README.md)) | **Experimental**: templates load and validate; the TPM, console and Ethernet are unvalidated on a Pi 5 |

## Architecture Notes

All `dedicated/` templates assume:

- **CA trust**: the platform CA bundle is baked into the install ISO and
  installed to the system trust store during installation.

- **Datastore**: QuicBaaS runs in **standalone embedded mode** (non-HA).
  `storage-backend: file` with `node-id: 1` and no join-addresses means
  Raft consensus is not engaged. For HA, use the `high-availability/`
  profile.

- **Secrets**: a generated secret is a reference of the form
  `kms://<path>?ensure=true&len=32&enc=base64` (or `enc=raw`, below). First
  boot generates and persists the value; every later boot returns the same
  bytes.

- **TPM auth encoding**: fields whose value becomes a TPM `TPM2B_AUTH` use
  `len=32&enc=raw` (32 random bytes, exactly the SHA-256 digest cap). These are
  every `srk-auth`, `webservice(s)[*].key.password`, and
  `acme.client.account.key.password` — any key with `platform-policy: true` has
  its password sealed into a TPM keyed-hash object whose `UserAuth` is that
  value, regardless of `store:`. A `len=32&enc=base64` value is 43 characters
  and the TPM rejects it with `TPM_RC_SIZE`. Non-TPM secrets keep `enc=base64`:
  `certificate-authority.identity[*].keys[*].password` (PKCS#8 encryption) and
  `bmc.password` (IPMI/Redfish account credential, must stay printable ASCII;
  `len=16`). The TPM PINs `platform.so-pin` and `platform.user-pin` use
  `enc=numeric`.
  See [docs/secrets/config-secret-schemes.md](../../../docs/secrets/config-secret-schemes.md).
