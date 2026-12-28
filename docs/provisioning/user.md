# Zero-Touch Provisioning — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> Bringing a new machine onto the platform, in the order it happens. Internals
> are in [engineering.md](engineering.md).

---

## What this is

A bare machine is racked and powered on. Without anyone logging into it, it
boots an installer, obtains its configuration, installs an operating system,
gets a hardware identity, and joins the platform.

The hard part is the beginning: **the machine has no identity, and the platform
must not trust anything the machine says about itself.**

---

## How that problem is solved

Before the machine boots, you create a **device profile** for it and an
**EAB credential** bound to that profile ([`docs/eab/`](../eab/)). When the
machine asks for its configuration, the platform checks, in this order:

1. a single-use nonce, valid for five minutes;
2. the EAB credential;
3. that a profile matches the machine's TPM endorsement key (EK) serial or its
   MAC address;
4. that the credential was issued for that profile;
5. that the EK certificate the machine presents is the one stored in the
   profile.

When all five hold, the configuration is delivered at once. When one fails, the
request is refused. No operator step comes in between: **creating the profile
and issuing the credential is the authorization.**

---

## Prerequisites

1. **A control plane** with the EAB credential service. For the PXE device
   workflow it also needs `pxe.enabled: true`.
2. **The lifecycle zones.** `provisioning` and `quarantine` are built in; there
   is nothing to create. A booting machine on `provisioning` reaches the
   enrollment services only
   ([lifecycle zones](../sdn/user.md#the-lifecycle-zones)). Check them with:

   ```bash
   platformctl sdn zone list --lifecycle-role provisioning
   platformctl sdn zone list --lifecycle-role quarantine
   ```

3. **The machine's EK certificate, EK serial and MAC address.**

---

## The flow

### 1. Create the device profile

```bash
platformctl device profile create \
    --name node-02 --role server \
    --ek-serial 1234567890 --mac 00:11:22:33:44:55 \
    --ek-cert ./node-02-ek.pem \
    --config-file ./node-02.yaml
```

Give the EK certificate. The platform refuses a profile without one unless
`provisioning.require-ek` is `false` or the profile is marked for first use
([config-delivery.md](config-delivery.md#ek-certificate-binding)).

For several machines with the same role, start from a
[template](#device-templates).

### 2. Issue the EAB credential

Issue it for the profile's ID, with an expiry that covers the install window:
[Issue a credential](../eab/user.md#issue-a-credential). The HMAC key is shown
once.

### 3. Boot the installer

Build an ISO ([Building images](#building-images)) and boot the machine from it,
or boot it from the network ([`docs/ipxe/`](../ipxe/)). A server with a BMC can
be booted remotely ([below](#installing-a-server-through-its-bmc)).

The ISO's automatic install takes its configuration from the server named when
the ISO was built, or from the ISO itself. It does not use the EAB credential. A
client that does calls the config delivery API, described with its requests and
answers in [config-delivery.md](config-delivery.md#api-endpoints-rest). The
commands `platformctl provision fetch-config` and `provision interactive` are
such clients ([cli.md](cli.md#2-platformctl-provision)). Give them the device's
EK certificate with `--ek-cert`: a server with its default settings requires it.

### 4. The machine installs

**The automatic install erases the disk named by `disk.device` in its
configuration.** It looks for a disk itself only when the configuration names
none. When the named disk is not there, the install stops.
A `diskless-nbd` node installs onto its network block device instead
([autoinstall](../installer/autoinstall.md)).

Two things an ordinary installer does not do:

- **Secure Boot digests can be signed remotely.** With
  `secure-boot.resign-mode: remote` the signing key stays on the platform: the
  machine sends a digest and receives a signature. Pass the credential to
  `platformctl install system` with `--provision-server-url`, `--eab-kid` and
  `--eab-hmac`
  ([every flag](../installer/cli.md#21-platformctl-install-system)).
- **FIDO2 disk unlock is enrolled during the installation** when it is
  configured, or when a key is attached and the disk is LUKS-encrypted. A failed
  enrollment does not stop the install.

**`--eab-hmac` is a credential.** Expand it from a protected file or variable; a
value typed on the command line lands in shell history and in the process table.

### 5. The machine reports completion

With `pxe.enabled` and `pxe.webhook-enabled` set, an installing node can report
that it is done to `POST /api/v1/pxe/webhook/complete`. The report is signed
with `pxe.webhook-secret` and sent over the device's own client certificate
([`docs/ipxe/api.md`](../ipxe/api.md) §4–§5). The secret is shared by every
installing node: treat it as a fleet credential.

**That is a report, not a fact.** Attestation establishes trust afterwards
([`docs/attestation/`](../attestation/)).

### 6. Authorize the device

```bash
platformctl pxe list
platformctl pxe authorize <device-id> --target-vlan 101
```

This moves an enrolled device from the provisioning network to its target VLAN.

---

## Pending sessions

A server without an EAB credential service cannot validate a credential, so it
does not refuse a machine that matches no profile. It opens a **session**
instead, and an operator decides. The same happens on a server with no device
profile service, but there a fulfilled session has no configuration to deliver.

On the machine, `platformctl provision interactive` shows the session's URL as a
QR code, with the URL below it, and waits. The last part of the URL is the
session ID. The code holds the URL and no credential; a terminal too narrow for
the code shows the URL alone. The operator then runs, elsewhere:

```bash
platformctl provision session list
platformctl provision session get <session-id>
platformctl provision session fulfill <session-id> --profile-id 42
```

`--profile-id` is a decimal number, not a name. Compare the session's EK serial
and MAC address with the machine in front of you before you fulfil it: on such a
server this step is the authorization. The waiting command writes the profile's
configuration to its `--output` file within 5 seconds.

A session expires after 30 minutes and does not survive a restart of the server.
The machine then has to ask again.

---

## Managing devices

`platformctl pxe` covers the device lifecycle:

```bash
platformctl pxe register --mac 00:11:22:33:44:55 --port <port-id>
platformctl pxe list
platformctl pxe get <device-id>
platformctl pxe get-by-mac 00:11:22:33:44:55
platformctl pxe events <device-id>

platformctl pxe authorize <device-id> --target-vlan <vlan-id>
platformctl pxe quarantine <device-id> --reason <reason>
platformctl pxe retry <device-id>
platformctl pxe set-state <device-id> --state <state> --reason <reason>
platformctl pxe set-enrolled <device-id> --certificate-serial <serial>
platformctl pxe remove <device-id>

platformctl pxe status
platformctl pxe stop
platformctl pxe start
```

The flags and states are in [cli.md](cli.md#5-platformctl-pxe); the same
operations as API calls are in [api.md](api.md#2-pxe-device-lifecycle).

**`pxe events` is the first thing to read when a machine did not come up.** It
is the device's provisioning history.

**Quarantine, then investigate, then retry.** `retry` sends a failed or
quarantined device back to `discovered`, three times by default
(`pxe.max-retries`).

---

## Device templates

A template is a named platform configuration that profiles are copied from.
Changing or deleting it later does not change the profiles already made.

```bash
platformctl device template create --name rack-server --role server \
    --description "Rack servers" --config-file ./server.yaml
platformctl device template list
platformctl device template create-profile <template-id> \
    --name node-02 --ek-serial 1234567890 \
    --mac 00:11:22:33:44:55 --ek-cert ./node-02-ek.pem
```

The flags given to `create-profile` override the template. To override single
configuration values, such as a hostname, use the API
([device templates](../device/user.md#task-5--templates)).

---

## Building images

Choose where the installer gets its configuration:

| Mode | Build with | Use it when |
|---|---|---|
| Embedded | `--platform-config` | The ISO is for one machine or one role, or there is no server to ask |
| Server | `--config-server` | One ISO serves many machines; the server picks the configuration by MAC address |
| Both | Both flags | The server is asked first and the embedded configuration is the fallback |

```bash
platformctl iso create --platform-config ./platform-config.yaml

platformctl iso create --config-server https://platform.example.com/config/mac \
    --ca-bundle ./ca-bundle.pem
```

With neither flag, the ISO embeds the default configuration for
`--platform-type`. An embedded configuration must contain `seal-pcrs:`. Every
flag is in
[`docs/installer/cli.md`](../installer/cli.md#31-platformctl-iso-create), the
modes in [`docs/installer/iso-building.md`](../installer/iso-building.md) and
the kernel parameters in
[`docs/reference/kernel-cmdline.md`](../reference/kernel-cmdline.md).

Start an installer configuration from a profile, and check it:

```bash
platformctl iso profile list
platformctl iso profile generate --profile production --output install-config.yaml
platformctl iso profile validate install-config.yaml
```

**Validate before you build**, and test the ISO before you boot hardware from
it:

```bash
platformctl iso test all --iso trusted-platform-alpine.iso
```

---

## Installing a server through its BMC

A stock daemon does not run the orchestrated `platformctl bmc provision`
workflow; the command is refused. Do the same steps one at a time: mount the ISO
as virtual media, set the one-time boot device, and reset the server.
[`docs/bmc/user.md`](../bmc/user.md) has the commands.

---

## Rebuilding a UKI after a kernel update

```bash
platformctl install uki-rebuild
```

**This changes what the machine measures at boot.** New PCR values invalidate:

- anything sealed to those PCRs (vTPM-sealed secrets, LUKS keys bound to PCRs)
- golden-PCR attestation policy that named the old values

Plan the re-seal and the policy update in the same window. Otherwise the fleet
fails attestation, and it looks like tampering.

---

## Troubleshooting

**The machine boots but gets no configuration.**
For an automatic install, check that the machine can reach the server named by
`platform_config=` on its kernel command line and that the server has a
configuration for its MAC address. For a config delivery client, read the status
code below.

**`401` on a config request: the EAB credential was refused.**
Wrong key ID or HMAC key, or the credential has expired, was revoked or was
already used. See [`docs/eab/`](../eab/user.md#troubleshooting).

**`403` on a config request.**
The credential is valid and something else does not fit: no profile matches the
machine, the credential was issued for another profile, the profile has no EK
certificate, or the machine presented none or a different one. The message
narrows it down:

| Message | Check |
|---|---|
| `eab credential is not bound to this device's profile` | That a profile matches the machine's EK serial or MAC address, and that the credential was issued for that profile |
| `ek certificate required for hardware-bound profile` | That the profile stores an EK certificate, and that the machine sent one |
| `ek certificate public key mismatch` | That the profile stores this machine's EK certificate |

**`400` with a nonce error.**
The exchange took longer than five minutes, or the nonce was already used. Get a
fresh nonce for each attempt.

**A provisioning session is pending.**
The server has no EAB credential service, or no device profile service. See
[Pending sessions](#pending-sessions).

**`429`.**
The listener's rate limit was reached; stagger the boots. On `pxe retry` it
means the device has used up its retries.

**`/api/v1/pxe/*` returns `409`.**
The PXE service is stopped (`platformctl pxe start`), or the device is in a
state that does not allow the operation. The message says which.

**`/api/v1/pxe/*` returns `503`.**
The daemon runs without the PXE service. Set `pxe.enabled: true` and complete the
`pxe:` section ([engineering.md](engineering.md#6-configuration)).

**A device is stuck in quarantine.**
Read `platformctl pxe events <device-id>` to find the reason, fix the cause,
then `retry`.

**A machine boots into the provisioning zone and cannot reach the enrollment
service.**
The zone permits enrollment traffic only. Check that the enrollment endpoint is
reachable from that zone ([`docs/sdn/`](../sdn/)).

**A fleet fails attestation after a kernel update.**
`uki-rebuild` changed the measurements. See above.

---

## Who may do what

Authorizing a PXE device needs the `pxe:write` scope and fulfilling a
provisioning session `provisioning:write`; reading needs `pxe:read` and
`provisioning:read`. The requests a booting machine makes take no token: the
machine proves itself inside the request. The details for each transport are in
[api.md](api.md#6-authorization).

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport
- [config-delivery.md](config-delivery.md) — the config request and its answers
- [architecture.md](architecture.md) — the pre-enrollment trust problem and how it is solved
- [`docs/device/`](../device/) · [`docs/eab/`](../eab/) · [`docs/sdn/`](../sdn/) ·
  [`docs/attestation/`](../attestation/) · [`docs/bmc/`](../bmc/) ·
  [`docs/bootstrap/`](../bootstrap/)
