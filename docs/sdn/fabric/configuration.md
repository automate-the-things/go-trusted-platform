# Fabric Configuration Reference

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `sdn.fabric` schema and its validation.

The `sdn.fabric` section describes the physical switches, their peer links and LAGs, and the port class
of every platform port. It carries no VLAN numbers: VLANs, allowed lists and native VLANs are derived
from `sdn.environment` by the network plan ([Architecture](architecture.md#the-switch-fabric-manager)).

The types carry matching `yaml` and `mapstructure` tags, so `yaml.v3` and viper with the platform
decode hook (platformd) accept the same YAML. `sdn.Config.Validate` runs `FabricConfig.Validate`.

## Top level

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `switches` | list | yes (≥1) | — | The switches |
| `peers` | list | no | empty | vPC/MC-LAG peer pairs; their peer-link ports carry the `peer-link` class |
| `lags` | list | no | empty | Link aggregation groups |
| `ports` | list | no | empty | Port class of each platform port |

## `switches[]`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `id` | string | yes | — | Unique switch ID |
| `vendor` | string | yes | — | Driver name (`cisco-nexus`) |
| `model` | string | no | empty | Hardware model |
| `mgmt-ip` | string | yes | — | Management address used for SSH |
| `credentials-ref` | string | no | empty | Reference to stored credentials; parsed, but the Nexus driver does not read it |
| `transport` | string | no | `ssh` | Name of the transport that reaches the switch. `ssh` is the only one that ships; the Nexus driver refuses an unknown name when it is made (`transport.ErrUnknownTransport`) |
| `ssh-port` | int | no | 22 | SSH port; `0` is the default |
| `ssh-user` | string | Nexus driver | — | SSH user |
| `ssh-password` | string | no | empty | SSH password (secret); parsed, but the Nexus driver does not read it |
| `ssh-key-path` | string | Nexus driver | — | Private key path; sealed into an enclave buffer on load |
| `known-hosts-path` | string | Nexus driver | — | The pinned host-key envelopes live in the directory that contains this path; there is no trust-on-first-use. See [Provisioning the host-key pin](#provisioning-the-host-key-pin) |

The Nexus driver authenticates with `ssh-key-path` only; its `Connect` refuses a switch that lacks
`ssh-key-path` or `known-hosts-path` (`nexus.ErrInvalidConfig`), or `ssh-user` (`nexus.ErrCommandExec`).

### Provisioning the host-key pin

The driver refuses a switch whose host key is not pinned. The pin is stored as an envelope under
`(service, switch id, mgmt-ip)`, and a flat OpenSSH `known_hosts` file is not read, so the
store cannot be hand-written. The `deployer-pin` binary is the supported way to write it, despite its
name: it writes the same pin the fabric driver reads back, and `--owner` selects whose pin it is. For a
fabric switch `--owner` is the switch `id`, not its address.

**Step 1 — read the switch's fingerprints out of band.** On the switch console (not over an SSH session
you have not already verified), for NX-OS `show ssh key`, or from the provisioning record or vendor key
sheet. `ssh-keyscan` is not a source: it reads the key back over the connection you are trying to verify,
so a machine-in-the-middle answers with its own key. Express each as `SHA256:` (`ssh-keygen -lf
<pubkey>`) and collect the fingerprint of *every* host key the switch holds, since the SSH handshake
decides which one is negotiated.

**Step 2 — pin, asserting those fingerprints.**

```bash
make build-deployer-pin        # also produced by `make build`
bin/deployer-pin \
  --host 192.0.2.11 \
  --owner leaf-1 \
  --dir /etc/platform/fabric \
  --expect-fingerprint SHA256:...ed25519...,SHA256:...ecdsa...
```

| Flag | Value for a fabric switch |
|------|---------------------------|
| `--host` | the switch's `mgmt-ip` |
| `--port` | the switch's `ssh-port`, when it is not 22 |
| `--owner` | the switch's `id` (`leaf-1` above) |
| `--dir` | the directory that *contains* `known-hosts-path` (`/etc/platform/fabric` above, for `known-hosts-path: /etc/platform/fabric/known_hosts`), not the configured path itself |
| `--expect-fingerprint` | mandatory; a key matching none of them is not written and the command exits non-zero |

Omitting `--owner` keys the pin by `--host`, and the driver, which looks it up by `id`, will not find it.
Rotation and the fingerprint check are the same as for the deployer; see
[`deployer-pin`](../../daemon/cli.md#73-deployer-pin). The physical-switch bootstrap path pins the same
way with `--owner` set to the switch `name`
([`switch/user.md`](../../switch/user.md)).

## `peers[]`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `switch-a`, `switch-b` | string | yes | — | Switch IDs; both must be declared |
| `peer-link-ports` | list | yes (≥1) | — | Ports forming the peer link, on both switches |
| `keepalive-dest` | string | no | empty | vPC keepalive destination; parsed, but no driver reads it |

The manager applies the `peer-link` class to these ports and mirrors the port lifecycle operations between
the two switches. It does not configure the vPC domain or its keepalive.

## `lags[]`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `id` | string | yes | — | LAG ID |
| `members` | list | yes (≥1) | — | `{switch-id, port}` |
| `port-channel-id` | int | yes | — | NX-OS port-channel number |
| `mclag` | bool | no | `false` | Multi-chassis LAG: the Nexus driver adds `vpc <port-channel-id>` |
| `lacp-mode` | string | no | empty | Channel-group mode, passed to the switch as written (`active`, `passive`); empty sends no mode |
| `lacp-rate` | string | no | empty | How often the other end is asked to send its link check: `fast` (every second) or `normal` (every 30 seconds). The Nexus driver sets it on each member port (`lacp rate`) before the port joins the group; empty leaves the switch's own rate. It needs `lacp-mode` `active` or `passive`: a group without LACP (`lacp-mode` empty or `on`) has no link check, so a rate for it is refused |
| `esi` | string | no | empty | Ethernet Segment Identifier; parsed, but the Nexus driver does not read it |

The Nexus driver creates a port-channel that is missing and leaves one that exists as it is, so a changed
member list, mode or rate is not applied to an existing port-channel.

The driver sends each configuration operation as one command line. A port name, `lacp-mode` or `lacp-rate`
that holds `;`, a line break or another control character would end its own command: the driver refuses it with
`ErrInvalidConfig`, which names the field, before it sends anything.

## `ports[]`

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `switch-id` | string | yes | — | Declared switch |
| `port` | string | yes | — | Interface (`Ethernet1/25`) or port-channel |
| `lag-id` | string | no | empty | LAG the port belongs to; parsed, but nothing acts on it |
| `class` | string | yes | — | `gateway`, `hypervisor`, `bmc`, `mgmt-uplink` or `peer-link` |
| `description` | string | no | empty | Free text; not written to the switch |

## Validation

`FabricConfig.Validate` refuses, with typed errors:

| Condition | Error |
|-----------|-------|
| No switches; duplicate switch ID; switch without `id`, `vendor` or `mgmt-ip` | `ErrInvalidFabricConfig` |
| Peer naming an undeclared switch | `ErrUnknownSwitch` |
| Peer without `switch-a`, `switch-b` or peer-link ports; LAG without ID, members or port-channel ID, with an unknown `lacp-rate`, or with a `lacp-rate` and a `lacp-mode` that is empty or `on` | `ErrInvalidFabricConfig` |
| Port without `switch-id` or `port` | `ErrInvalidPortRef` |
| Port on an undeclared switch | `ErrUnknownSwitch` |
| Unknown class | `ErrUnknownPortClass` |
| The same port assigned twice | `ErrDuplicatePort` |

A LAG member that names an undeclared switch is not caught here: `ApplyFabric` returns `ErrUnknownSwitch`
for it. When the manager applies a class, the plan must be able to realise it: a `bmc` port in an environment
whose `management` zone is omitted fails with `ErrPortClassPlan` (wrapping `netplan.ErrEmptyPortClass`).
