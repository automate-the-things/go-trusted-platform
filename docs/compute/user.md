# Compute — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
> Running VMs and containers on the platform, in the order you do it. Internals
> are in [engineering.md](engineering.md).

---

## What this is

VMs (QEMU/KVM) and containers (Podman) on platform nodes. A VM has a virtual
TPM, so it can be attested separately from the host it runs on.

A node runs one compute backend. Without a `compute:` section it runs
containers; with `provider: local-qemu` it runs VMs. AWS, Azure and GCP backends
exist but are compiled out by default.

---

## Prerequisites

1. **For VMs: a node whose daemon configuration selects the VM backend.** Set
   `enablekvm` for hardware acceleration.

   ```yaml
   compute:
     provider: local-qemu
     enablekvm: true
   ```

2. **For VMs: a bridge to attach to.** It is the daemon's `networkbridge`,
   `br-int` unless configured. See [`docs/sdn/`](../sdn/).
3. **For containers on a host with a TPM: `docker` or `podman` installed.**
   Without one the daemon refuses to start any container, because it could not
   measure it.

---

## Creating a VM you can attest

```bash
platformctl compute create --name web-01 \
    --firmware uefi-secure-boot \
    --label tenant=tenant-a \
    --start
```

Two settings matter most:

**The virtual TPM.** On by default (`--tpm`). Without one the VM cannot produce
a quote, so it can never be attested. `--tpm=false` leaves it off, and no
command adds one later.

**`--firmware uefi-secure-boot`.** `--firmware` defaults to `uefi`, without
Secure Boot; `uefi-secure-boot` turns both on. The daemon refuses
`--firmware bios`: VMs boot UEFI firmware.

**A create the daemon cannot honour is refused, not approximated.** A BIOS VM,
a CD-ROM boot or a bridge other than the daemon's own fails with
`code = InvalidArgument` naming the field, and nothing is created. If `--start`
cannot start the new VM, the daemon deletes it and reports why.

Then confirm it. `create` prints the VM's ID; every later command takes that ID,
not the name:

```bash
platformctl compute list --all
platformctl compute get "$VM_ID"
```

**`list` shows only running VMs unless you pass `--all`.** A VM created without
`--start` does not show by default.

---

## Running a container

```bash
platformctl container create --name api \
    --image registry.example.com/apps/api:1.4.2

platformctl container start "$CONTAINER_ID"
platformctl container list
platformctl container logs "$CONTAINER_ID" --follow --timestamps
```

**`create` applies the name, the image and `--attest`, and leaves the container
stopped.** The other `create` flags (`--env`, `--port`, `--mount`, `--memory`,
`--cpu`, `--privileged`, `--tpm-access`, `--start` and the rest) are accepted
but have no effect. Put the settings a container needs in its image, and start
it with `container start`.

An image reference may name any registry the node can reach. Pulls from the
platform's own registry can also require the node to be attested; see
[`docs/registry/`](../registry/).

---

## Reading a log

```bash
platformctl compute logs "$VM_ID" --tail 100
platformctl compute logs "$VM_ID" --follow
platformctl container logs "$CONTAINER_ID" --tail 100
```

`--follow` needs the `grpc` or `unix` transport. The other forms work over every
transport. Reading a VM's log takes `vm:read`, and a container's `container:read`.

A program reads the log in pages, from the oldest line:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
    "https://platform.example.com/api/v1/compute/vms/$VM_ID/logs?lines=1000"
```

For a container the path is `/api/v1/compute/containers/<id>/logs`. The answer
has `entries`, `nextCursor` and `end`. Send `nextCursor` back as `cursor` to get
the next page, until `end` is true. Keep the last cursor: with it, a later read
answers only what was written since.

A page has 500 lines unless you ask for another number from 1 to 5,000, and at
most 1 MiB. It can be shorter than you asked, so go by `end` and not by the
number of lines.

**A cursor holds only until the VM or container starts again.** After that it is
refused with `log position is gone: the oldest position left is <cursor>`. Go on
from the cursor in that message.

All arguments are in [api.md](api.md#logs-are-read-in-pages).

---

## Attesting a workload

VM attestation is on the API, not in the CLI. The VM must be running and have a
virtual TPM:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
    https://platform.example.com/api/v1/compute/vms/$VM_ID/attest \
    -d "{\"nonce\": \"$(openssl rand -base64 32)\"}"
```

The reply carries the quote, its signature, the nonce, the PCR values and the
`signature_algorithm`. Send those back to
`POST /api/v1/compute/vms/<id>/attest/verify` to check them, with the algorithm
unchanged.

For a container, `POST /api/v1/compute/containers/<id>/attest` returns a quote
from the **host's** TPM, because containers have no virtual TPM.
`platformctl container attest <id>` prints that quote, its signature and the PCR
values.

---

## Snapshots and disks — API only

The CLI has no snapshot or disk verbs. Use REST. Snapshots and disk attachment
need a running VM:

```bash
API=https://platform.example.com/api/v1/compute/vms/$VM_ID
AUTH="Authorization: Bearer $TOKEN"

curl -s -H "$AUTH" -X POST   $API/snapshots \
    -d '{"config": {"name": "before-upgrade", "memorySnapshot": true, "diskSnapshot": true}}'
curl -s -H "$AUTH"           $API/snapshots
curl -s -H "$AUTH" -X POST   $API/snapshots/before-upgrade/restore
curl -s -H "$AUTH" -X DELETE $API/snapshots/before-upgrade

curl -s -H "$AUTH" -X POST   $API/disks \
    -d '{"disk": {"path": "/var/lib/platformd/compute/data-01.qcow2", "sizeGb": 50}}'
curl -s -H "$AUTH" -X PATCH  $API/disks/$DISK_ID -d '{"newSizeGb": 80}'
curl -s -H "$AUTH" -X DELETE $API/disks/$DISK_ID
```

`path` is on the node and is required. If no file is there, the daemon creates a
qcow2 image of `sizeGb`.

A snapshot always covers memory and disk together; asking for one without the
other is refused.

---

## Migrating a VM

```bash
platformctl compute migrate "$VM_ID" --destination worker-02.example.com:10443 --live
```

`--destination` is the **destination daemon's mTLS gRPC endpoint**, not a
hostname: migration is daemon-to-daemon.

**Only a running VM without a virtual TPM can migrate.** VMs have one by
default, so plan for this at creation with `--tpm=false`.

**`--live` requires shared storage**, declared in the source daemon's
configuration (`shared_storage`). Without `--live` the VM is paused while its
memory and disk are copied. To control each step yourself, use the staged pair
`PrepareMigration` and `FinalizeMigration` on the API; see
[VM migration](engineering.md#vm-migration).

---

## Deleting things

```bash
platformctl compute delete "$VM_ID"
platformctl container remove "$CONTAINER_ID"
```

**Deleting a VM removes its boot disk for good.** It also stops the VM first if
it is running. `--force` and `--delete-disks` change none of this. Back up what
you need first. Disks you attached from another directory stay, and so does a
virtual TPM the platform's vTPM service issued.

Removing a container stops it if it is running. `--force` and `--volumes` have
no effect.

---

## Troubleshooting

**"compute: provider <name> is not compiled into this build …"**
The `compute:` configuration names a cloud provider and the binary was built
without its build tag (`awscompute`, `azurecompute`, `gcpcompute`). The daemon
logs *"Compute orchestrator not available (container operations will fail)"*
with this message as the reason, and runs without compute.

**Every VM command answers FailedPrecondition.**
The node runs the container backend. Set `provider: local-qemu`.

**VM creation is refused because the maximum number of instances is reached.**
A daemon holds at most 100 VMs. Delete the ones you no longer need.

**A VM is stopped after a reboot whose caller gave up.**
A reboot stops the VM and then starts it. If the caller disconnects or its
deadline passes while the guest shuts down, the shutdown finishes and the VM
stays stopped. Start it again, or delete it.

**A Secure Boot VM is refused because no vTPM generator is configured.**
Such a VM needs a virtual TPM issued by the platform's vTPM service, and that
service did not start. The daemon's log says why. See
[`docs/vtpm/`](../vtpm/).

**A VM cannot be attested.**
It is not running, or it was created with `--tpm=false`.

**A VM will not migrate.**
It has a virtual TPM, it is not running, or `--live` was asked for without
shared storage. The error says which.

**A container will not start on a host with a TPM.**
The host has neither `docker` nor `podman`, so the launch could not be measured
and is refused. Install one and restart the daemon.

**A container ignores its environment, ports or limits.**
`container create` accepts those flags but does not apply them. See
[Running a container](#running-a-container).

**`container logs --stdout` does not show the errors.**
`--stdout` or `--stderr` given alone shows that output only. Leave both out to
see both.

**A VM you created does not appear in `list`.**
`list` shows only running VMs by default. Pass `--all`.

---

## One thing to be aware of

**`ExecContainer` runs an arbitrary command inside a workload.** It needs
`container:write`; treat that grant as shell access on every container the
caller can name. The MCP tool `container_exec` needs `container:write` too. On
the web service every compute request needs the `admin` role. See
[api.md §7](api.md#7-authorization).

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport
- [VM migration](engineering.md#vm-migration) — live and cold VM migration
- [architecture.md](architecture.md) — how compute is put together
- [`docs/vtpm/`](../vtpm/) · [`docs/attestation/`](../attestation/) ·
  [`docs/sdn/`](../sdn/) · [`docs/registry/`](../registry/)
