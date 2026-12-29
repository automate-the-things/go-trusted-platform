# Supermicro X10 — deployment profile

Templates in this directory target Supermicro X10-generation boards
(X10SDV / X10SRi / X10DRi class). This file records what the **hardware**
needs before any of them will install: settings that live in BIOS setup
and cannot be expressed in a template. Read it before the first PXE install
of a node, and again before a re-provision.

What this page says about the board's BIOS and BMC was observed on X10SDV
nodes. Another board or firmware release can differ.

## BIOS settings required for UEFI PXE install

The Trusted Platform installer is **UEFI-only** (`docs/installer/user.md`).
It lays down a signed UKI at `EFI/BOOT/BOOTX64.EFI` on a GPT disk and
registers a UEFI NVRAM entry for it. Booted under legacy BIOS, the install
fails at the boot-entry step (`/sys/firmware/efi not present`). By then the
disk is already partitioned and written, so set the ROM mode first.

Three settings, all three required.

| Setting | Where | Required value | Default |
|---|---|---|---|
| **Onboard LAN1 Option ROM** | Advanced → PCIe/PCI/PnP Configuration | `EFI` | `Legacy` |
| **Network Stack** | Advanced → Network Stack Configuration | `Enabled` | `Disabled` |
| **IPv4 PXE Support** | Advanced → Network Stack Configuration | `Enabled` | `Disabled` |

LAN1 is `eth0`. `control-plane.yaml` and `compute.yaml` configure only the
bonded 10G ports `eth6` and `eth7`; `gateway.yaml` uses `eth0` as its first WAN
uplink. If the node PXE-boots from a different port, set that port's Option ROM
instead.

### Why all three, and what each failure looks like

- **Option ROM = `Legacy`.** The NIC PXE-boots with the legacy ROM. The boot
  server sees `arch 0x0000` and serves `undionly.kpxe`. The installer runs
  under legacy BIOS, writes the disk and then fails. This is the state
  to catch *before* the installer runs; see
  [Verifying](#verifying-before-the-installer-touches-the-disk) below.
- **Option ROM = `EFI`, Network Stack = `Disabled`.** Switching the ROM
  removes the legacy "Network Card" boot entry from NVRAM, but the firmware
  does **not** create a UEFI network entry until the Network Stack is
  enabled. With no network entry at all, boot order falls straight through
  to the disk and the node boots its old OS. No DHCP traffic appears.
- **All three set.** The firmware enumerates a `UEFI: IP4 …` boot entry,
  the NIC announces `arch 0x0007`, and the boot server serves `ipxe.efi`.

The UEFI network entry may not appear until the **second** reboot after
enabling the stack; Supermicro enumerates it late.

## If UEFI PXE does not complete

On some of these boards the UEFI PXE client gets its address and then never
starts the TFTP download:

```
arch 0x0007  →  Discover → Offer → Request → ACK   (Your-IP, siaddr, file ipxe.efi)
             →  no TFTP request
```

Do not switch the Option ROM to `Legacy` to get past this: TFTP then completes,
but the installer is UEFI-only and fails after it has written the disk. Install
the node over BMC virtual media instead, with `boot_method: virtual-media` in
its `bootstrap.yaml` entry
([docs/bootstrap/user.md](../../../../../../docs/bootstrap/user.md)).

Changing the Option ROM mode **adds and removes boot entries**: setting it to
`EFI` deletes the legacy `Network Card` entry and (once the Network Stack is
enabled) creates one `UEFI: IP4 …` entry per port; setting it back to `Legacy`
reverses that. Re-check the boot order after either change.

## What the BMC can and cannot do on this firmware

On the X10 BMC (Redfish `ComputerSystem.v1_3_0`, IPMI 2.0):

- **`BootSourceOverrideTarget` offers `Pxe` but not `UefiPxe`**, and there
  is no `BootSourceOverrideMode`. A `Pxe` override fires the **legacy** ROM
  regardless of the OPROM setting and regardless of NVRAM boot order. Do not
  use the override to trigger a UEFI PXE install; it cannot.
- **IPMI `chassis bootdev pxe options=efiboot` does not switch the ROM
  mode** either. The `efiboot` option is accepted and ignored for network.
- **`chassis bootparam get 5` reports `BIOS PC Compatible (legacy) boot`
  on a node that booted under UEFI** (`/sys/firmware/efi` present).
  That line is not a boot-mode signal.
- `UefiHdd` **is** offered and works. It is the recovery path for a node
  that installed correctly but whose firmware falls through to PXE: set
  `UefiHdd` / `Continuous` and the installed UKI boots on every reset.

The only way to get a UEFI PXE boot on this firmware is the NVRAM
**BootOrder** with the UEFI network entry first — no override involved.

## NVRAM BootOrder and the installer

The installer deletes any earlier `Trusted Platform` boot entry and creates a
new one for the UKI, which `efibootmgr --create` puts **first** in BootOrder
(`configureUEFIBoot`, `pkg/installer/installer.go`). If the entry cannot be
created, the installer logs a warning and carries on. Being first works around
the X10 *legacy* PXE failure `PXE-E79: NBP is
too big to fit in free base memory`, which otherwise halts the firmware at
"Reboot and Select proper Boot device" instead of falling through to the
disk. A re-install through a BMC `Cd` override is not affected by it.

Consequence: after one successful install, a UEFI network entry that the
BIOS boot-order screen shows *above* "Hard Disk" is still **below**
`Trusted Platform` in NVRAM, because `Trusted Platform` is a file-path entry
outside the device-class grouping the screen displays. A plain reset boots
the UKI; the node never netboots. To re-provision over PXE, move the UEFI
network entry ahead of it (from the running OS via `efivars`, or in BIOS
setup), then reset. With the Option ROM set to `EFI` the `PXE-E79` failure does
not apply.

## Verifying before the installer touches the disk

The boot server logs the client architecture on the first DHCP Discover.
Check it **before** autoinstall starts, because the installer refuses a legacy
boot only after it has written the disk:

```
arch 0x0000, undionly.kpxe   → legacy ROM: power the node off
arch 0x0007, ipxe.efi        → UEFI: let the install run
```

## Certificate identity: which CA issues what

The control plane is the enterprise/privacy CA for this profile. It enrols
every other node and issues that node its IAK and IDevID over ACME
`enroll-01`, so the node's device identity chains to the control-plane CA —
not to anything the node minted itself.

That has a consequence for the node's own TLS listener, and it is the reason
`gateway.yaml` and `compute.yaml` set:

```yaml
certificate:
  acme:
    challenge: device-attest-01
```

Without it, `issueWebServiceCertificate` falls to its local-CA branch and the
node serves a certificate issued by its OWN CA (`ca01.gw…`, `ca01.compute…`).
Two things then fail:

- The reporting collector verifies a node against the platform anchor — the
  control-plane CA, and nothing else.
  A locally-issued certificate cannot chain there, so the collector's mTLS
  fails against every node and remote attestation produces no verdict.
- The bootstrap orchestrator's post-install health probe verifies against the
  control-plane bundle it captured during the CP phase, and fails identically.

`device-attest-01` makes the node prove the enrolment it already holds and
take its operational certificate from the control-plane CA, per
[docs/architecture/deployment-reference.md](../../../../../../docs/architecture/deployment-reference.md).

**The control plane itself is the exception** and deliberately has no
`acme.challenge` on its listener: it is the CA, so it issues its own.

`control-plane.yaml` also carries the `attestation.reporting` block that
starts the collector. That key is also the gate on the control plane
registering itself as a device in its own registry, so a control plane
without it is absent from its own fleet view.

## Gateway node: the NAT64 translator packages

`gateway.yaml` lists Alpine's Jool packages in `os.packages` —
`jool-modules-lts`, `jool-tools` and `jool-tools-openrc` — so the gateway node
can run gatewayd's `nat64:` section. Only the gateway carries them; the control
plane and compute nodes do not run gatewayd. A gateway-role ISO prefetches the
same three into its offline repository.

`gatewayd.yaml` ships the `nat64:` section commented out, because its
`translator-port` and `pool4` addresses are site decisions. Uncommenting it
yields a section the gateway accepts as-is (the profile's template test loads it
that way). With it enabled, the gatewayd init script platformd writes at first
boot runs `modprobe jool` before starting the daemon.

`jool-modules-lts` is built for exactly one `linux-lts` release. Upgrade the
two together: a kernel that outruns the module package leaves `jool`
unloadable, the init script warns and starts gatewayd anyway, and gatewayd
refuses the `nat64:` section (`ErrNAT64ModuleUnavailable`) instead of passing
IPv6-only traffic untranslated. See `docs/gateway/user.md`, "IPv6-only clients".

## Other notes

- **Serial-over-LAN** works (`ipmitool -I lanplus … sol activate`). The
  templates name no console: the Supermicro entry in `pkg/quirks/registry.go`
  sets it, with `console=ttyS0,115200n8` last. The SOL session shows
  only *new* output — a static screen (BIOS setup, an idle prompt) reads as
  empty. Send a key to refresh.
- The BMC's **system event log (SEL) can fill and stop logging**. Clear it
  (`ipmitool sel clear`) after commissioning.
- A successful install **powers the node off** rather than rebooting. A
  powered-off node after an install is the success case, not a failure.
- **Every secret is a `kms://` reference**, the platform PINs included
  (`platform.so-pin`, `platform.user-pin`). platformd generates them on its
  first start and returns the same values on every start after; nothing
  earlier in the boot reads them. Put no literal PIN or password in an
  override ([docs/device-templates.md](../../../../../../docs/device-templates.md#platform-pins)).

### Gateway overlay fields

`gatewayd.yaml` includes a disabled `gateway.overlay:` example. The overlay
cannot be enabled beside the firewall, NAT or load balancer
(`ErrOverlayServiceConflict`), so enabling it on this profile means disabling
`gateway.firewall`.

| Field | Value and rules |
|---|---|
| `local-vtep` | The gateway's fabric VLAN address |
| `access-port` | The OVS port that carries workload VLANs into the overlay |
| `rr-peers` | The control-plane route reflectors. None may be `passive`: the overlay's EVPN speaker dials them from `local-vtep` and opens no listener, because the transit speaker already holds TCP 179. Each reflector must accept the session from that address |
| `overlay-asn` | A private 2-octet ASN, 64512-65534 |
| `vnis` | The L2VNIs the overlay joins at start, each with the access-port VLAN that carries it (VLAN 1801 carries VNI 40100 here). The overlay reports healthy only while it carries all of them |
| `default-vni` | One of `vnis` |
| `subnet` (of a VNI) | An IPv4 network from the tenant pool `10.E.192.0/18` (198.18.192.0/24 here). It makes the VNI routed: every VTEP answers for the subnet's first host address. Subnets may not overlap |
| `anycast-gateway-mac` | Required with any `subnet`. Unicast and non-zero, and outside `02:00:xx:xx:xx:xx`, the range of the VTEPs' router MACs (derived from `local-vtep`) |
| `l3vni` | Routes between VTEPs (40999 here). A 24-bit VNI that is not in `vnis`; needs a routed VNI and `rr-peers` |
| `verdict-max-age` | Maximum age of a signed attestation verdict accepted when a remote VTEP is admitted. Default 15m |
| `verdict-clock-skew` | How far ahead of the gateway's clock that verdict may be dated. Default 30s |
| `admission-sweep-interval` | How often installed VTEPs are re-admitted. Default 30s |

Without `subnet`, `anycast-gateway-mac` and `l3vni` the overlay bridges only.
