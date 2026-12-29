# iPXE Network Boot — API

> **Status: NORMATIVE** · Scope: `pkg/ipxe/` capabilities on every transport, plus the boot-time wire surface · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. Two surfaces that are easy to confuse

`pkg/ipxe` **serves** DHCP, TFTP and HTTP. None of those is one of the
platform's six transports. They are boot-time network protocols spoken to
firmware that has no identity and no TLS stack, and they are documented in §3
as a wire surface rather than as an API.

Separately, the platform has a **PXE control plane** — register a device, get it
by MAC, authorize it, quarantine it, retry it, start and stop the service. That
is `PXEService` (15 RPCs, `pkg/api/grpc/proto/pxe.proto`) and it *does* exist on
REST, gRPC, QUIC and MCP, and in process through the SDK's embedded transport.
**It is owned by provisioning and documented in
[`docs/provisioning/api.md`](../provisioning/api.md) §2.** It is summarised in
§4 here with a pointer, and not duplicated.

So the answer to "what is the iPXE API?" is: **`pkg/ipxe` itself has no platform
API surface.** No REST route, no gRPC service, no QUIC opcode and no MCP tool
belongs to it. It is a library with a wire surface.

**The transport model itself is [`docs/daemon/api.md`](../daemon/api.md)** —
the six protocol constants, the QUIC frame and status vocabulary, the category
opcode table, and the platform-wide authorization picture. This file does not
repeat any of it.

---

## 2. `pkg/ipxe` capabilities

`Embedded` here means an in-process Go call. `ServiceRegistry`
(`sdk/go/transport/embedded/adapter.go`) has a `PXE` field, but it carries
`pkg/compute/pxe`'s service — **not** `ipxe.Server` — so there is no embedded
*transport* route to any row below either.

| Capability | Embedded Go call | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|
| Construct a boot server | `ipxe.NewServer(*ServerConfig, logger)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Start / stop all services | `(*Server).Start(ctx)`, `.Stop()`, `.RunWithSignals(ctx)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Wait for readiness | `(*Server).Ready()`, `.WaitForReady(timeout)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Query server state | `(*Server).IsRunning()`, `.ServerIP()`, `.HTTPServer()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Default and validate configuration | `ipxe.DefaultServerConfig()`, `ipxe.DefaultConfig()`, `(*ServerConfig).Validate()`, `(*BootEntry).Validate()`, `ipxe.ParseDHCPv4(option, value)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Resolve the server IP | `(*ServerConfig).GetServerIP()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Run DHCP standalone | `ipxe.NewDHCPServer(*DHCPConfig, logger, opts...)` → `Start(ctx, bound)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Choose a boot file by client architecture | `ipxe.DefaultBootFilenameByArch()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Substitute the DHCP socket | `ipxe.WithPacketConnFactory(f)`, `(*DHCPServer).SetConnFactory(f)`, `ipxe.DefaultPacketConnFactory` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Raw-socket DHCP transport | `ipxe.NewServerRawConn(iface, serverIP, port)` (Linux; stubbed elsewhere) | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Allocate / release / renew an IP | `IPAllocator.Allocate` / `.Release` / `.Renew` / `.GetLease` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| In-memory lease table | `ipxe.NewInMemoryAllocator(start, end, leaseTime)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| IPAM-backed leases | `ipxe.NewIPAMAllocator(alloc, poolID, leaseTime)`; `.PoolID()`, `.LeaseCount()`, `.SyncFromIPAM(ctx)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Inject an allocator | `ipxe.WithIPAllocator(a)`, `(*DHCPServer).SetAllocator(a)`, `.GetAllocator()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Serve iPXE firmware | `ipxe.NewTFTPServer(cfg, serverIP, logger)` → `Start(ctx, bound)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Serve boot scripts and files | `ipxe.NewHTTPServer(cfg, logger)` → `Start(ctx, bound)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Resolve a MAC to boot info | `(*HTTPServer).SetDeviceLookup(DeviceLookup, *ScriptGenerator)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Generate a per-device iPXE script | `ipxe.NewScriptGenerator(addr, logger)` → `GenerateScript(*DeviceBootInfo)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Generate the fallback menu | `(*ScriptGenerator).GenerateDefaultMenu([]BootEntry)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Choose boot entries by architecture | `ipxe.EntriesForArchitecture(entries, arch)`, `ipxe.ClientArchitectures(architecture)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Extract boot files from an ISO | `ipxe.ExtractBootFiles(isoPath)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| Build an isolated test network | `ipxe.NewTestEnv(*TestEnvConfig, logger)`; `Setup`, `Start`, `Ready`, `Stop`, `Cleanup`, `TapName`, `ServerIP`, `ServerConfig`, `Network`; `ipxe.DefaultTestEnvConfig()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |

`IPAllocator.GetLease` returns the exported `*Lease` (`IP`, `MAC`,
`ExpiresAt`), so a type outside the package can implement `IPAllocator` and be
passed to `WithIPAllocator`. See
[engineering.md](engineering.md) §2.

---

## 3. The boot-time wire surface

**Not one of the six transports.** These are the protocols the server speaks to
firmware. They take no platform token; see
[architecture.md](architecture.md) §6.

### 3.1 DHCP — UDP 67

| Direction | Content |
|---|---|
| In | `DISCOVER`, `REQUEST`, and `RELEASE`, which frees the client's lease; other message types are ignored. Client type is read from option 60 (`PXEClient` or `U-Boot` prefix) or the presence of option 93; iPXE is read from option 77 user class or option 60, either equal to `iPXE` |
| Out | `yiaddr` from the `IPAllocator`; `siaddr` = server IP; `file` = the arch-selected boot filename, or the iPXE script URL for an iPXE client; option 1 subnet mask; option 3 router when `DHCPGateway` set; option 6 with every `DHCPDNS` server, in order, when the list is non-empty; option 51 lease time |
| Out, PXE client that is not iPXE | Also option 60 `PXEClient`, option 43 = `{0x06, 0x01, 0x08, 0xFF}`, and the client's option 97 echoed when it sent one |
| Out, Raspberry Pi bootloader | No boot filename; option 60 `PXEClient`, option 43 with the bootloader's match string (`RaspberryPiOption43` overrides it), option 97 echoed, option 66 when `TFTPServerName` is set |
| Out, proxy mode (`DHCPProxyOnly`) | An `OFFER` with boot options and no address, to PXE clients only; a `REQUEST` is left to the network's own DHCP server |

Option-93 to boot filename:

| Option 93 | Filename |
|---|---|
| `0x0000` legacy BIOS x86 | `undionly.kpxe` |
| `0x0006` UEFI IA32 | `ipxe32.efi` |
| `0x0007` UEFI x64 | `ipxe.efi` |
| `0x0009` UEFI byte code | `ipxe.efi` |
| `0x000b` UEFI AArch64 | `snponly-aarch64.efi` |
| `0x0016` arm64 U-Boot | `snponly-aarch64.efi` |
| anything else | `ServerConfig.BootFilename` (default `ipxe.efi`) |

A client that sends no option 93 counts as `0x000b` when its vendor class is
`U-Boot.armv8`, and as `0x0000` otherwise.

Non-PXE clients are ignored unless `DHCPRespondToAll` is set. A packet whose
`chaddr` is empty or all zeros is ignored whatever its type: leases are keyed
on the hardware address.

### 3.2 TFTP — UDP 69

Read-only. Four filenames are served from memory: `ipxe.efi` (required at
startup), and `ipxe32.efi`, `undionly.kpxe` and `snponly-aarch64.efi`
(optional), plus every name in `FirmwareOverrides`. Any other name is looked up
under `TFTPDir` when that is set; otherwise it gets `ErrFirmwareNotFound`.
Transfer timeout 5 s.

### 3.3 HTTP — TCP 8080

`ReadTimeout` and `WriteTimeout` are 30 s; every request is logged with method,
path, status, duration and remote address.

The port is `ServerConfig.HTTPPort`. Under the bootstrap container it is set
from `pxeboot --http-port`, which the deployer drives from
`deployer.bootstrap_http_port` ([`docs/bootstrap/engineering.md`](../bootstrap/engineering.md) §5).

**The bootstrap container serves `/boot/device/` twice, identically.** It wires
its manifest into this server with `SetDeviceLookup`, so the route below is
what `/boot.ipxe` chains; and it runs its own `http.Server` on
`ServerConfig.DeviceScriptPort` — `--device-script-port`, defaulting to
`--http-port` + 1 — which the deploy gate probes as its readiness signal. A
known MAC gets the same script from both (one lookup, one generator); an
unknown MAC gets a 404 here and, on the second listener, a script that chains
`/boot.ipxe`. That listener is where a port conflict on the deployer kills
pxeboot, which is why the port is configurable rather than derived-only. It
also serves `GET /boot/uki/{mac}.efi`, an installed `diskless-nbd` node's UKI
read from its NBD export, which that node's device script boots
([bootstrap engineering](../bootstrap/engineering.md#the-diskless-nbd-runtime-path));
this server has no such route.

| Method | Path | Purpose | Registered when |
|---|---|---|---|
| GET | `/boot.ipxe` | Stage-two entry script | always |
| GET | `/menu.ipxe` | Boot menu built from `BootEntries` | always |
| GET | `/boot/device/{mac}.ipxe` | Per-device script from `DeviceLookup` + `ScriptGenerator` | only when **both** are set before `Start` |
| GET | `/boot/{name}.ipxe` | Per-boot-entry script | always; the longer `/boot/device/` prefix takes the per-device scripts |
| GET | `/health` | Liveness | always |
| GET | `/static/*` | Files under `static/` in the server's working directory | always |
| GET | `/files/*` | Files under `LocalFilesDir` | `LocalFilesDir != ""` |
| GET | `/data/*` | Files under `DataDir` — kernel, initramfs, ISOs, and the Raspberry Pi's signed HTTP boot files (`/data/http-boot/{boot.img,boot.sig}`, the EEPROM's `HTTP_PATH=data/http-boot`) | `DataDir != ""` |
| GET | `/media/status` | Open files under `DataDir` with read offsets and opener process names — the orchestrator's evidence that a virtual-media host is reading the ISO | always (503 if `DataDir == ""`, 405 on any other method) |
| GET | `/proxy/https/{host}/{path}` | HTTPS→HTTP relay for iPXE | always |
| PUT | `/installs/{hostname}/{filename}` · `/installs/mac/{mac}/{filename}` | Install-log upload, 201 when stored | always; 403 on a `DeviceFacing` listener |
| GET | `/installs/` · `/installs/{hostname}/` | HTML index | always; 403 on a `DeviceFacing` listener |
| GET | `/installs/{hostname}/{filename}` | Serve a stored log as `text/plain` | always; 403 on a `DeviceFacing` listener |
| PUT | `/config/mac/{mac}/{key}` | Orchestrator stages a per-node value, 201 when stored | only on a listener with `UnauthenticatedConfigWrites` (the bootstrap container); otherwise 403, and always 403 on a `DeviceFacing` listener (platformd). 503 if `InstallsDir == ""` |
| GET | `/config/mac/{mac}/{key}` | Node reads the staged value | always; 403 on a `DeviceFacing` listener, 503 if `InstallsDir == ""` |

**The two MAC formats are not the same.**

| Route | Accepted form | Handling |
|---|---|---|
| `/boot/device/{mac}.ipxe` | colons **or** dashes, any case | lowercased and dashes rewritten to colons, then passed to `DeviceLookup` — so the lookup callback always sees `aa:bb:cc:dd:ee:ff` |
| `/config/mac/{mac}/{key}` | **lowercase, dash-separated only** | matched against `^mac/([0-9a-f\-]{12,17})/…$`; a colon-separated or uppercase MAC is a 400 |

`GET /health` returns `{"status":"healthy"}` as `application/json`.

`GET /media/status` returns the media watcher's cumulative record:

```json
{"data_dir":"/data","since":"…","sampled_at":"…","interval":250000000,
 "files":[{"path":"/data/x.iso","opens":1,"max_pos":1048576,"open_samples":812,
           "first_seen":"…","last_seen":"…",
           "openers":[{"name":"smbd","client":"198.51.100.103","opens":1,"open_samples":812,"open_events":1,
                       "pos_changes":640,"max_pos":1048576,
                       "first_seen":"…","last_seen":"…","last_activity":"…"}]}]}
```

The watcher starts with the server when `DataDir` is set and scans
`/proc/*/fd` every 250 ms for descriptors that resolve under `DataDir`
(pxeboot's own excluded), reading each one's `fdinfo` `pos:` and the holder's
`/proc/<pid>/comm`; pxeboot and smbd share the container's PID namespace, so no
`smbstatus` is involved. The record is cumulative since `since`, per file and per holding process
name: `open_samples` counts the samples in which the file was open,
`first_seen`/`last_seen` bracket them, `max_pos` is the furthest offset ever
seen, `opens` the descriptors open at the last sample (0 once closed — the
history stays). Each `openers` entry carries the same for one process — keyed by process
name **and** `client`, the address in smbd's per-connection process title:
Debian's `smbd: client [ip]` in cmdline, or Alpine/musl's `smbd[ip]` carried
in the 15-byte `comm` (a title cut short of its closing bracket is captured
as an IP prefix and reported with `"client_truncated":true`), so two BMCs
reading the same ISO are two entries — plus
`open_events` (samples in which it was found holding the file after not
holding it at the previous sample — a fresh open) and `pos_changes` (samples in
which its summed descriptor offsets moved — data flowing), with
`last_activity` the last sample that counted either. A read that began and
ended between two client polls is therefore still on record, and an idle
descriptor held across a power cycle is not activity.

The orchestrator uses the `smbd` entries for the node's own BMC address to
judge whether a host booted virtual media. It uses every `smbd` entry only
when none carries a `client`, and matches a truncated `client` as a prefix, so
two BMC addresses with the same prefix are not told apart. **The evidence is
advisory**: when no read was seen, the orchestrator logs that and continues to
wait for the install log.

`files` is `[]` when nothing was ever open. The route answers 503 until the
watcher runs (no `DataDir`), until its first successful scan, and whenever its
latest successful scan is older than four intervals.

**Other path constraints, enforced:**

- `{mac}` on `/config/mac/…` matches `[0-9a-f\-]{12,17}`.
- `{key}` matches `[a-z0-9][a-z0-9._\-]{0,64}`.
- An install-log upload takes a lowercase `{hostname}` (`[a-z0-9.\-]{1,254}`)
  or a `{mac}` as above, and a lowercase `{filename}`
  (`[a-z0-9][a-z0-9._\-]{0,254}`); any other path is a 400.
- `..` anywhere in a `/config/` or `/installs/` path is a 400.
- Config values are capped at 256 KiB (`maxConfigValueBytes`); install-log
  uploads at 16 MiB (`maxInstallLogUploadBytes`). A larger body is a 413.
- Uploads are written as `.partial` and atomically renamed, so a half-uploaded
  log never appears in the index.
- `/proxy/` accepts `https` only; anything else is a 400. TLS verification is
  mandatory, TLS 1.3 is the floor, and the root pool is `ProxyCACertPool` or the
  system pool. Loopback, private, link-local, multicast and shared-address
  destinations are refused with a 502 on every listener, unless the URL is
  exactly a configured boot entry's asset. A `DeviceFacing` listener (platformd) fetches only the boot-entry asset URLs
  and `ProxyAllowedHosts` (pxe `proxy-allowed-hosts`), on every redirect hop,
  and answers 403 otherwise. The proxy follows at most 5 redirects, each to an
  `https` URL and dialled through the destination guard; a sixth, or one to
  another scheme, is a 502 before it is fetched. Logged proxy URLs carry no query or user info.

**Keys the orchestrator stages:** `hostname`, `installer.yaml`, `ca-bundle.pem`
and `bootstrap-spki-pin`. The server stores plain
bytes and interprets nothing — the consumer decides the format.

### 3.4 Status codes

| Code | When |
|---|---|
| 200 | Success |
| 201 | Install log or config value stored |
| 400 | Malformed `/config` or `/installs` path, bad MAC or key shape, `..`, non-HTTPS proxy scheme, missing MAC on `/boot/device/` |
| 403 | A route the listener does not serve (`/config`, `/installs`), a proxy URL that a `DeviceFacing` listener does not allow, a directory under `/files` or `/data` |
| 404 | Unknown boot entry, unknown device, unknown file, unknown stored value |
| 405 | Method not allowed on `/config`, `/installs` or `/media/status` |
| 413 | Config value over 256 KiB or install log over 16 MiB |
| 500 | Device lookup error, a boot entry with an initrd only, or a directory, read or write failure |
| 502 | Proxy fetch failed, a refused destination address or redirect included. Any answer of the upstream itself is passed on with its own status |
| 503 | `/config/*` or `/installs/*` with no `InstallsDir` configured; `/media/status` with no `DataDir`, before its first successful scan, or with a record older than four sampling intervals |

The QUIC status vocabulary in [`docs/daemon/api.md`](../daemon/api.md) §4 does
not apply here — nothing on this surface speaks QUIC.

---

## 4. The PXE control plane — owned elsewhere

Fifteen capabilities on REST, gRPC, QUIC and MCP, documented row by row in
[`docs/provisioning/api.md`](../provisioning/api.md) §2. Summarised so a reader
who arrived here can find them:

| Capability group | REST base | gRPC | QUIC | MCP |
|---|---|---|---|---|
| Device lifecycle — register, list, get, get-by-MAC, remove, update state, set enrolled | `/api/v1/pxe/devices` | `PXEService` | `0xEC`–`0xEF`, remove `0xFF`; get-by-MAC and set-enrolled `0xCF` subs `0x30`, `0x31` | `pxe_*` |
| **Authorize / quarantine / retry** | `/api/v1/pxe/devices/{id}/…` | `PXEService` | `0xFC`, `0xFD`, `0xFE` | `pxe_authorize_device`, `pxe_quarantine_device`, `pxe_retry_device` |
| Events | `GET /api/v1/pxe/devices/{id}/events` | `GetEvents` | `0xCF` sub `0x32` | `pxe_get_device_events` |
| Service status / start / stop | `/api/v1/pxe/status`, `/start`, `/stop` | `GetStatus`, `StartService`, `StopService` | `0xCF` subs `0x33`, `0x34`, `0x35` | `pxe_service_status`, `pxe_start_service`, `pxe_stop_service` |
| Install-complete webhook | `POST /api/v1/pxe/webhook/complete` | `WebhookComplete` | `0xCF` sub `0x36` | `pxe_webhook_complete` |
| Gateway-side provisioning — register, state, install complete | `/api/v1/provisioning/devices/{mac}/…` ([provisioning api.md](../provisioning/api.md) §4) | `ProvisioningGateway` (4 RPCs) | — | — |

**The install-complete webhook route exists only when the operator sets
`pxe.ServiceConfig.WebhookEnabled`** (default `false`). Disabled, the path is
not registered and answers 404 like any unknown path. Enabled, it admits only
a report that passes two checks, in this order:

1. **HMAC signature.** The `X-PXE-Webhook-Signature` header is `sha256=`
   and the lower-case hex HMAC-SHA256 of the raw request body under
   `pxe.ServiceConfig.WebhookSecret`, which must be at least 14 bytes.
2. **Device identity.** The TLS connection carries a verified mTLS
   client certificate chain, and the lower-case hex SHA-256 of its leaf
   certificate is the IDevID fingerprint recorded for the device registered
   under the MAC address the report names. A re-enrolment before install
   completion replaces the recorded fingerprint; once the install-complete
   webhook has presented it, the fingerprint is binding and a later enrolment
   does not change it.

The refusals:

| Status | When |
|---|---|
| `401` | no webhook secret configured, or one shorter than 14 bytes (every report is refused); `X-PXE-Webhook-Signature` missing or wrong; no verified device client certificate on the connection |
| `400` | the body cannot be read or is over 64 KiB, does not decode, or names no MAC address |
| `403` | no device is recorded for the reported MAC; the device has no IDevID fingerprint recorded; the client certificate is not the one whose fingerprint is recorded for that device (for example another device's certificate) |

Any other failure of the device lookup maps through the normal error writer (a
server without the device lookup answers service unavailable). The HMAC secret
is shared by every machine; the client certificate is what ties a report to one
device, so a report signed with the right secret but sent over another
device's certificate is refused.

**The `REST base` column is a locator, not the contract.** It gives the prefix a
route hangs under. The normative path **and HTTP method** of all fifteen are
the first column of [`docs/provisioning/api.md`](../provisioning/api.md) §2;
the operator routes are also listed in §5.

**The SDK REST transport carries all fifteen** (`sdk/go/transport/rest/adapter.go`).
The MAC and the device id travel only in the path. `ListDevices` sends its
filter as the query parameters [`docs/provisioning/api.md`](../provisioning/api.md)
§2 defines: `state` as the enum name, then `mac_address`, `vlan`, `limit` and
`offset`. Unset fields are left out.

**QUIC carries all fifteen.** Eight methods have a direct opcode in
`sdk/go/wire/quicwire/protocol.go`: list `0xEC`, get `0xED`, register `0xEE`,
update state `0xEF`, authorize `0xFC`, quarantine `0xFD`, retry `0xFE`, remove
`0xFF`. The other seven ride the provisioning category `0xCF` as subs
`0x30`–`0x36` (`sdk/go/wire/quicwire/pxe_opcodes.go`).

---

## 5. Authorization

**The wire surface takes no platform token.** No scope gates DHCP, TFTP or the
HTTP routes in §3; the control is the network segment, and a `DeviceFacing`
listener serves none of the bootstrap-only routes. See
[architecture.md](architecture.md) §6.

**The control plane is scoped on gRPC.** Both catalogs are default-deny
([`docs/auth/architecture.md`](../auth/architecture.md)), and every `PXEService`
RPC is in the gRPC scope catalog (`pkg/api/grpc/method_permissions.go`):

| Permission | RPCs |
|---|---|
| `pxe:read` | `GetDevice`, `GetDeviceByMAC`, `GetEvents`, `GetStatus`, `ListDevices` |
| `pxe:write` | `Authorize`, `Quarantine`, `RegisterDevice`, `Retry`, `SetDeviceEnrolled`, `StartService`, `StopService`, `UpdateState`, `WebhookComplete` |
| `pxe:delete` | `RemoveDevice` |

Authorizing or quarantining a PXE device therefore needs `pxe:write`.

**QUIC and MCP take the same scopes.** Each QUIC opcode and `0xCF` sub
carries the scope of its RPC (`pkg/api/quic/opcode_permissions.go`), and each of
the fifteen `pxe_*` MCP tools is classified with it (`pkg/api/mcp/pxe_tools.go`);
a caller without the scope is refused before the service is reached.

**REST takes the same scopes.** Every operator route admits only the system
tenant; a router with no system-tenant guard set refuses them all with `403`.
Behind the platform-token middleware each operator route also takes, on top of
the admin role gate, the scope its RPC takes on
gRPC; a token without it gets `403`. The route table names the RPC and reads the
scope from the gRPC catalog (`pkg/webservice/v1/rest/pxe/router.go`), so the two
cannot drift. Under the legacy JWT handler, which carries roles and no scopes,
the role gate alone applies.

| Route | RPC | Scope |
|---|---|---|
| `GET /api/v1/pxe/status` | `GetStatus` | `pxe:read` |
| `POST /api/v1/pxe/start` | `StartService` | `pxe:write` |
| `POST /api/v1/pxe/stop` | `StopService` | `pxe:write` |
| `GET /api/v1/pxe/devices` | `ListDevices` | `pxe:read` |
| `POST /api/v1/pxe/devices` | `RegisterDevice` | `pxe:write` |
| `GET /api/v1/pxe/devices/mac/{mac}` | `GetDeviceByMAC` | `pxe:read` |
| `GET /api/v1/pxe/devices/{id}` | `GetDevice` | `pxe:read` |
| `DELETE /api/v1/pxe/devices/{id}` | `RemoveDevice` | `pxe:delete` |
| `PUT /api/v1/pxe/devices/{id}/state` | `UpdateState` | `pxe:write` |
| `POST /api/v1/pxe/devices/{id}/enrolled` | `SetDeviceEnrolled` | `pxe:write` |
| `POST /api/v1/pxe/devices/{id}/authorize` | `Authorize` | `pxe:write` |
| `POST /api/v1/pxe/devices/{id}/quarantine` | `Quarantine` | `pxe:write` |
| `POST /api/v1/pxe/devices/{id}/retry` | `Retry` | `pxe:write` |
| `GET /api/v1/pxe/devices/{id}/events` | `GetEvents` | `pxe:read` |

`POST /api/v1/pxe/webhook/complete` takes neither the admin gate nor a scope:
its caller is a booting node, which presents an HMAC of the body under
`WebhookSecret` and its device certificate instead (§4). Its RPC, `WebhookComplete`, needs
`pxe:write`. [`docs/provisioning/api.md`](../provisioning/api.md) §6
covers the provisioning half of the control plane.

---

## 6. Versioning

Nothing here is versioned by the platform. The compatibility contracts are:

- **DHCP option 93 architecture values** — assigned by RFC 4578 and
  IANA.
- **The boot-file names** `ipxe.efi`, `ipxe32.efi`, `undionly.kpxe`,
  `snponly-aarch64.efi` — must match what `TFTPServer.loadFirmware` populates and what
  `DefaultBootFilenameByArch` hands out. Changing one without the other
  offers clients a file the server does not have.
- **The HTTP path shapes** in §3.3 — `autoinstall.sh` and the bootstrap
  orchestrator both hard-code them.
- **The kernel-argument names.** `GenerateScript` emits `platform_config=`,
  `platform_role=`, `platform_hostname=` and `bootstrap_strategy=`. The bootstrap
  container's media sets (`pkg/bootstrap/container`) add `alpine_repo=`,
  `platform_apk_mirror=`, `platform_bin_url=`, `platform_debug=` and
  `platform_debug_sink=`, and give `platform_config=` themselves.
