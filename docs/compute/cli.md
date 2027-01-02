# Compute — CLI

> **Status: NORMATIVE** · Scope: `platformctl compute`, `platformctl container` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The verbs are in `pkg/cli/commands/compute/` and `pkg/cli/commands/container/`.

---

## 1. Two command groups

```
platformctl compute      Virtual machine operations
platformctl container    Container orchestration operations
```

**The VM group is called `compute`, not `vm`.** Its `Short` string is "Virtual
machine operations".

### Global flags

The persistent flags of the root command (`pkg/cli/commands/root.go`), precedence
**flag > environment > config file > default**:

| Flag | Short | Default | Environment |
|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` |
| `--server` | | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | `false` | |
| `--no-color` | | `false` | `NO_COLOR` |

**Short-flag shadowing.** `compute list` and `container list` bind `-f` to
`--filter` and `-l` to `--limit`, while the `create` verbs bind `-l` to
`--label`. `compute delete` and `container remove` bind `-f` to `--force`, and
`compute logs` and `container logs` bind it to `--follow`.
`container remove --volumes` has no short form: `-v` is the global
`--verbose`. **Use long forms in scripts.**

---

## 2. `platformctl compute`

| Verb | Positional | Purpose |
|---|---|---|
| `create` | — | Create a new virtual machine |
| `list` | — | List virtual machines |
| `get` | `<vm-id>` | VM details |
| `start` | `<vm-id>` | Start a VM |
| `stop` | `<vm-id>` | Stop a running VM |
| `reboot` | `<vm-id>` | Reboot a VM (stop, then start) |
| `suspend` | `<vm-id>` | Pause a running VM in memory |
| `resume` | `<vm-id>` | Continue a suspended VM |
| `delete` | `<vm-id>` | Delete a VM |
| `migrate` | `<vm-id> --destination <host:port>` | Migrate to another host |
| `logs` | `<vm-id>` | Get the log of a VM |
| `attest` | `<vm-id>` | Write the attestation evidence of a running VM |
| `verify-attestation` | `<vm-id> --evidence <file> --nonce <hex>` | Verify that evidence |

`list` is also `ls`; `get` is also `inspect` and `describe`; `delete` is also
`rm` and `remove`. **`<vm-id>` is the ID that `create` and `list` print, not the
VM's name.**

### `compute create`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--name` | `-n` | string | | VM name (**required**) |
| `--cpus` | | uint32 | `2` | vCPU cores |
| `--memory` | | uint64 | `2048` | Memory in MB |
| `--disk-size` | | uint64 | `20` | Boot disk size in GB |
| `--firmware` | | string | `uefi` | `uefi`, `uefi-secure-boot`; the daemon refuses `bios` |
| `--secure-boot` | | bool | `false` | Enable UEFI Secure Boot |
| `--tpm` | | bool | `true` | Attach a virtual TPM 2.0 (vTPM); `--tpm=false` creates the VM without one |
| `--boot-device` | | string | `disk` | `disk`, `cdrom`, `network` |
| `--network-bridge` | | string | | Network bridge name |
| `--label` | `-l` | string array | | Labels (`key=value`), repeatable |
| `--start` | | bool | `false` | Start immediately after creation |

**The daemon applies every flag or refuses the create.** With the `local-qemu`
provider, `--firmware bios` and `--boot-device cdrom` are refused with
`code = InvalidArgument` naming the field, and so is a `--network-bridge` other
than the orchestrator's own; nothing is created. If `--start` cannot start the
VM, the daemon deletes it and the command fails with the start error. The full
list of what CreateVM honours and refuses is in
[api.md §2](api.md#2-vm-lifecycle).

**`--firmware` defaults to `uefi`, and `--secure-boot` does not.** Secure Boot
needs UEFI firmware. Use `--firmware uefi-secure-boot` when you want it
configured as one thing. Secure Boot also needs `ovmfcodesecure` in the
daemon's compute configuration.

**`--tpm` is what makes a VM attestable.** Without a virtual TPM the VM cannot
produce a quote, so there is nothing to attest with
[`compute attest`](#compute-attest). It is on by default; `--tpm=false` is the
way to leave it off.

```bash
platformctl compute create --name web-01 \
    --firmware uefi-secure-boot \
    --label tenant=tenant-a --label role=web \
    --start
```

### `compute list`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--all` | `-a` | bool | `false` | Show all VMs; **default shows only running** |
| `--filter` | `-f` | string array | | `state=<state>` or `label=<key>=<value>`, repeatable |
| `--limit` | `-l` | int32 | `100` | Maximum number of VMs to list |

`list` without `--all` hides stopped VMs. A VM you created but did not start is
invisible by default. A `state` filter replaces that default, and any other
filter key is refused.

```bash
platformctl compute list --filter state=stopped --filter label=role=web
```

### `compute get` and `compute start`

No flags beyond the global ones.

```bash
platformctl compute start "$VM_ID"
platformctl compute get "$VM_ID" --output json
```

### `compute delete`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | `-f` | bool | `false` | Accepted; has no effect |
| `--delete-disks` | | bool | `false` | Accepted; has no effect |

**With the `local-qemu` provider, delete stops a running or suspended VM and
removes its work directory, which holds the boot disk.**
Neither flag changes that. Back up what you need before you delete.

```bash
platformctl compute delete "$VM_ID"
```

### `compute stop`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | | bool | `false` | Kill the VM at once instead of asking the guest to shut down |
| `--timeout` | `-t` | uint32 | `0` | Seconds the guest gets to shut down before it is terminated; `0` takes the daemon default (30), the maximum is 3600 |

`--force` and `--timeout` together are refused with InvalidArgument: a forced
stop does not wait.

```bash
platformctl compute stop "$VM_ID" --timeout 120
```

### `compute reboot`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | | bool | `false` | Turn the VM off at once instead of shutting it down cleanly; the VM then starts again |

```bash
platformctl compute reboot "$VM_ID"
```

### `compute suspend` and `compute resume`

No flags. `suspend` needs a running VM and `resume` a suspended one; a VM in
the wrong state fails with the daemon's error (FailedPrecondition over gRPC,
QUIC and MCP; HTTP 409, read back as AlreadyExists, over REST).

```bash
platformctl compute suspend "$VM_ID"
platformctl compute resume "$VM_ID"
```

### Transports

Every VM verb above reaches the daemon over `grpc`, `unix`, `rest`, `quic` and
`mcp`, with the same request on each.

### `compute migrate`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--destination` | `-d` | string | | Destination daemon **mTLS gRPC endpoint** (`host:port`) — **required** |
| `--live` | | bool | `false` | Live migration; **requires shared storage**. Without it the guest is paused while its memory and disks are copied |
| `--bandwidth` | | uint64 | `0` | Transfer limit in Mbps; `0` is unlimited |

The destination is a daemon endpoint, not a hostname: migration goes
daemon-to-daemon over mTLS gRPC. The VM must be running, and **a VM with a
virtual TPM cannot migrate**, so it must have been created with `--tpm=false`.
`--live` also needs `shared_storage` enabled in the compute configuration of both
daemons, the source and the destination.

```bash
platformctl compute migrate "$VM_ID" --destination worker-02.example.com:10443 --live
```

### `compute logs`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--follow` | `-f` | bool | `false` | Print new lines as the VM writes them |
| `--tail` | `-n` | uint32 | `0` | Number of lines from the end; `0` is all |
| `--since` | | string | | Leave out lines before this RFC 3339 time |
| `--until` | | string | | Leave out lines after this RFC 3339 time; not with `--follow` |

The command reads the log in pages, up to its end, over every transport.
`--follow` needs the `grpc` or `unix` transport and is refused on the others.
The caller needs `vm:read`.

`--output json` and `--output yaml` print `entries` and their `count` once the
log is read; `table` prints one message per line.

```bash
platformctl compute logs "$VM_ID" --tail 100
platformctl compute logs "$VM_ID" --since 2026-10-13T08:00:00Z --until 2026-10-13T09:00:00Z
```

### `compute attest`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--nonce` | | string | generated | Hex-encoded nonce the evidence answers |
| `--pcrs` | | string | | Comma-separated PCR indices, 0 to 23; without it the daemon quotes 0 to 7 |

Writes a quote of the VM's virtual TPM to standard output as JSON, with either
`--output table` or `--output json`; `yaml` is refused. The VM must be running
and have a virtual TPM. A nonce the command generates is printed on standard
error as `nonce: <hex>`. Keep it: `verify-attestation` needs it.

```bash
platformctl compute attest "$VM_ID" --nonce "$NONCE" --pcrs 0,7 > evidence.json
```

### `compute verify-attestation`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--evidence` | | string | | File `compute attest` wrote (**required**) |
| `--nonce` | | string | | Hex-encoded nonce the evidence was asked for with (**required**) |

Sends the evidence to the daemon, which checks it against the VM's own virtual
TPM, so the VM must be running. **The command exits non-zero when the evidence
is not verified**, in every output format. A file that is not whole, or that has
a field this version of `platformctl` does not know, is refused before anything
is sent.

```bash
platformctl compute verify-attestation "$VM_ID" --evidence evidence.json --nonce "$NONCE"
```

---

## 3. `platformctl container`

| Verb | Positional | Purpose |
|---|---|---|
| `create` | — | Create a container |
| `list` | — | List containers |
| `get` | `<container-id>` | Container details |
| `start` | `<container-id>` | Start |
| `stop` | `<container-id>` | Stop |
| `remove` | `<container-id>` | Remove |
| `logs` | `<container-id>` | Get logs |
| `exec` | `<container-id> -- <command> [args...]` | Run a command in a running container |
| `metrics` | `<container-id>` | Show a container's resource usage |
| `attest` | `<container-id>` | Print a container's quote, signature and PCR values |

`list` is also `ls` and `ps`; `get` is also `inspect` and `describe`; `remove`
is also `rm` and `delete`. `get`, `start` and `metrics` have no flags beyond the
global ones. **`<container-id>` is the ID that `create` and `list` print, not the
container's name.** The daemon names a container `<name>-<suffix>` in Podman.

### `container create`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--name` | `-n` | string | | Container name (**required**) |
| `--image` | `-i` | string | | Container image (**required**) |
| `--env` | `-e` | string array | | Environment variables (`KEY=value`) |
| `--label` | `-l` | string array | | Labels (`key=value`) |
| `--port` | `-p` | string array | | Port mappings (`hostPort:containerPort[/protocol]`) |
| `--mount` | `-m` | string array | | Volume mounts (`hostPath:containerPath[:ro]`) |
| `--privileged` | | bool | `false` | Run privileged |
| `--network-mode` | | string | | `bridge`, `host`, `none` |
| `--memory` | | string | | Memory limit, e.g. `512m`, `1g` |
| `--cpu` | | string | | CPU limit, e.g. `1`, `2`, `4` |
| `--cmd` | | string array | | Command to run |
| `--workdir` | `-w` | string | | Working directory |
| `--tpm-access` | | bool | `false` | **Mount the host TPM device into the container** |
| `--attest` | | bool | `false` | Measure the container into the TPM event log on create |
| `--start` | | bool | `false` | Start immediately after creation |

**The daemon applies `--name`, `--image` and `--attest`.** The command checks
and sends the other flags, and the daemon accepts them without effect: the
container has no extra environment, labels, ports, mounts, limits, privileges or
TPM device, and it stays stopped whatever `--start` says. Start it with
`container start`. A container gets the host TPM only through the daemon's own
Podman setting ([Embedded Podman runtime](engineering.md#embedded-podman-runtime)). `--attest` measures
and verifies the container on create; if that fails, the command fails and names
the container it left behind.

```bash
platformctl container create --name api --image registry.example.com/apps/api:1.4.2 --attest
platformctl container start "$CONTAINER_ID"
```

### `container list`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--all` | `-a` | bool | `false` | Ask for containers in every state |
| `--filter` | `-f` | string array | | `state=`, `label=`, `name=` or `image=`, repeatable; another key is refused |
| `--limit` | `-l` | int32 | `100` | Maximum number of containers to ask for |

**The daemon lists every container it manages, in every state.** It accepts the
state, label and limit it is sent without applying them, so the three flags do
not change the list.

```bash
platformctl container list --output json
```

### `container logs`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--follow` | `-f` | bool | `false` | Print new lines as the container writes them |
| `--tail` | `-n` | uint32 | `0` | Number of lines from the end; `0` is all |
| `--since` | | string | | Leave out lines before this RFC 3339 time |
| `--until` | | string | | An RFC 3339 time. The daemon refuses it: a container's lines have no times |
| `--timestamps` | `-t` | bool | `false` | With `--follow`, start each line with the time it was read; without it, no line has a time |
| `--stdout` | | bool | **`true`** | Show stdout |
| `--stderr` | | bool | **`true`** | Show stderr |

The command reads the log in pages, up to its end, over every transport.
`--follow` needs the `grpc` or `unix` transport and is refused on the others.
The caller needs `container:read`.

A followed log ends when the container ends, starts again or is removed.

Both outputs are shown. `--stdout` or `--stderr` given alone shows that output
only, so `--stderr` is the same as `--stdout=false`.

The lines of a container have no times. `--since` therefore leaves out an output
to which nothing was written from that time on, and shows the other in full.

```bash
platformctl container logs "$CONTAINER_ID" --tail 100 --follow
```

### `container stop`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--timeout` | `-t` | uint32 | `10` | Accepted; the daemon stops with its own configured timeout |

```bash
platformctl container stop "$CONTAINER_ID"
```

### `container remove`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | `-f` | bool | `false` | Accepted; a running container is always stopped and removed |
| `--volumes` | | bool | `false` | Accepted; has no effect |

```bash
platformctl container remove "$CONTAINER_ID"
```

### `container exec`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--env` | `-e` | string array | | Environment variable of the command (`KEY=value`), repeatable |
| `--workdir` | `-w` | string | | Working directory of the command |

The command follows two dashes, and everything after them reaches it unchanged.
Put the flags of `exec` before the dashes. The command gets no input and no
terminal, and its output is printed when it has ended.

What the command wrote to standard output and to standard error is printed to
the same two streams, with nothing added. **`platformctl` exits with the
command's own status.** When the command did not run, for example because the
daemon refused, `platformctl` prints the error and exits with 1.

With `--output json` or `yaml`, standard output holds one document with
`container_id`, `exit_code`, `stdout` and `stderr`, and the exit status is the
same.

```bash
platformctl container exec "$CONTAINER_ID" -- ls -l /srv
platformctl container exec "$CONTAINER_ID" --env MODE=check --workdir /srv -- sh -c 'echo "$MODE"'
```

### `container metrics`

Prints the figures the daemon reads when it answers: CPU usage in percent,
memory used and its limit in MB, bytes read from and written to disk, bytes
received and sent on the network, and uptime in seconds. The table leaves out a
memory limit or an uptime of 0. The fields of the JSON and YAML document are
`cpu_usage_percent`, `memory_used_mb`, `memory_limit_mb` (left out when 0),
`disk_read_bytes`, `disk_write_bytes`, `network_rx_bytes`, `network_tx_bytes`
and `uptime_seconds`.

```bash
platformctl container metrics "$CONTAINER_ID"
platformctl container metrics "$CONTAINER_ID" --output json
```

### `container attest`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--nonce` | | string | generated | Hex-encoded nonce |
| `--pcrs` | | string | | Comma-separated PCR indices, 0 to 23 |

Calls the `AttestContainer` operation
([api.md §5](api.md#5-attestation-of-workloads)) and prints the TPM quote, its
signature, the PCR values and the attestation key that the daemon answers, with
the container's ID, name, image, image and configuration digest, state, and the
nonce and PCR indices given. Binary values are hex-encoded.

The command fails when the daemon refuses, or answers without a quote or a
signature. It also fails when the daemon did not verify the evidence; the
evidence is still printed, with `verified` false.
The platform's other attestation verbs are in
[`docs/attestation/cli.md`](../attestation/cli.md).

```bash
platformctl container attest "$CONTAINER_ID" --pcrs 0,7
```

---

## 4. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| VM snapshots (create, list, get, delete, restore) | REST, gRPC, QUIC, MCP |
| Disk attach / detach / resize | REST, gRPC, QUIC, MCP |
| VM metrics | REST, gRPC, QUIC, MCP |
| Console attach | gRPC streaming only |
| Two-phase migration (`Prepare` / `Finalize`) | REST, gRPC, QUIC, MCP |

---

## 5. Cloud providers need build tags

`compute create` against AWS, Azure or GCP requires the daemon to be built with
`awscompute`, `azurecompute` or `gcpcompute`. Without the tag the daemon fails
to build its orchestrator at start-up with *"compute: provider <name> is not
compiled into this build …"*, logs *"Compute orchestrator not available
(container operations will fail)"*, and runs without one. That is a build fact,
not a runtime failure.
