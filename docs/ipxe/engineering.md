# iPXE Network Boot — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/ipxe/`, `cmd/pxeboot` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Package layout

| File | Holds |
|---|---|
| `config.go` | `ServerConfig` (alias `Config`), `BootEntry`, `EFISigner`, `DefaultServerConfig`, `DefaultConfig`, `Validate`, `GetServerIP`, `ParseDHCPv4`, `EntriesForArchitecture`, `ClientArchitectures`, the `Default*` constants |
| `server.go` | `Server`, `NewServer`, `Start`, `Stop`, `Ready`, `WaitForReady`, `IsRunning`, `ServerIP`, `HTTPServer`, `RunWithSignals` |
| `dhcp_server.go` | `DHCPServer`, `DHCPConfig`, `NewDHCPServer`, `DHCPServerOption`, `WithIPAllocator`, `WithPacketConnFactory`, `SetConnFactory`, `SetAllocator`, `GetAllocator`, `PacketConnFactory`, `DefaultPacketConnFactory`, `DefaultBootFilenameByArch` |
| `dhcp_rawconn_linux.go` | `ServerRawConn` over `AF_PACKET` (build-tagged Linux) |
| `dhcp_rawconn_stub.go` | The non-Linux `ServerRawConn` stub, same method set |
| `dhcp_udpconn_linux.go`, `dhcp_udpconn_stub.go` | `dhcpServerSocketControl`: the options set on the DHCP UDP socket before it binds; Linux, and the stub for other systems |
| `ipam_allocator.go` | `IPAllocator`, `InMemoryAllocator`, `IPAMAllocator`, `NewInMemoryAllocator`, `NewIPAMAllocator` |
| `tftp_server.go` | `TFTPServer`, `NewTFTPServer`, `Start`; firmware URLs and cache resolution |
| `http_server.go` | `HTTPServer`, `NewHTTPServer`, `SetDeviceLookup`, `Start`, `DeviceLookup` |
| `script_generator.go` | `ScriptGenerator`, `DeviceBootInfo`, `NewScriptGenerator`, `GenerateScript`, `GenerateDefaultMenu` |
| `iso.go` | `ExtractBootFiles` |
| `media_status.go` | `MediaOpener`, `MediaOpen`, `MediaStatus` and the `/media/status` handler: which processes have files under `DataDir` open |
| `media_watch.go` | `mediaWatcher`, the sampler behind `/media/status` |
| `clock.go` | The time source of the lease tables, replaceable in tests |
| `hook.go` | Lets the repository's own tests replace the HTTP and TFTP listeners of a `ServerConfig` through `internal/ipxehook` |
| `testenv.go` | `TestEnv`, `TestEnvConfig`, `DefaultTestEnvConfig`, `NewTestEnv`, `Setup`, `Start`, `Ready`, `Stop`, `Cleanup`, `TapName`, `ServerIP`, `ServerConfig`, `Network` |
| `errors.go` | Sentinels, structured error types, `MessageError`, `WrappedError`, `SentinelCauseError` (§5) |

`cmd/pxeboot/main.go` builds a `container.ServerConfig` and calls
`container.NewServer`, which owns the `ipxe.Server`. From `pkg/ipxe` itself it
uses only `DefaultBindHost` and `ParseDHCPv4`.

## 2. Exported surface

### Lifecycle

```go
func NewServer(cfg *ServerConfig, logger *logging.Logger) (*Server, error)
func (s *Server) Start(ctx context.Context) error
func (s *Server) Stop() error
func (s *Server) Ready() <-chan struct{}
func (s *Server) WaitForReady(timeout time.Duration) error
func (s *Server) IsRunning() bool
func (s *Server) ServerIP() net.IP
func (s *Server) HTTPServer() *HTTPServer
func (s *Server) RunWithSignals(ctx context.Context) error
```

Before it constructs anything, `NewServer` validates the config, resolves the server IP through `GetServerIP`, and **mutates the config
in place** to fill `ExternalURL` (`http://<ip>:<httpPort>`) and `IPXEScript`
(`<ExternalURL>/boot.ipxe`) when either is empty. It creates the DHCP server
only when `EnableDHCP` is set.

### DHCP

```go
func NewDHCPServer(cfg *DHCPConfig, logger *logging.Logger, opts ...DHCPServerOption) (*DHCPServer, error)
func WithIPAllocator(allocator IPAllocator) DHCPServerOption
func WithPacketConnFactory(factory PacketConnFactory) DHCPServerOption
func DefaultBootFilenameByArch() map[uint16]string
```

`PacketConnFactory` has one method,
`CreateConn(iface string, serverIP net.IP, useRawSocket bool) (net.PacketConn, error)`.
`DefaultPacketConnFactory` has one field, `Port` (0 means 67). With
`useRawSocket` it returns `NewServerRawConn(iface, serverIP, port)`; otherwise
a UDP socket on the unspecified address with `SO_BROADCAST` set, bound to the
interface.

### Allocation

```go
type IPAllocator interface {
    Allocate(ctx context.Context, mac net.HardwareAddr, hostname string) (net.IP, error)
    Release(ctx context.Context, mac net.HardwareAddr) error
    GetLease(ctx context.Context, mac net.HardwareAddr) (*Lease, error)
    Renew(ctx context.Context, mac net.HardwareAddr) error
}

func NewInMemoryAllocator(rangeStart, rangeEnd net.IP, leaseTime time.Duration) *InMemoryAllocator
func NewIPAMAllocator(allocator ipam.Allocator, poolID string, leaseTime time.Duration) (*IPAMAllocator, error)
```

`IPAMAllocator` adds `PoolID()`, `LeaseCount()` and `SyncFromIPAM(ctx)`.

`GetLease` returns `*Lease`, an exported struct with the fields `IP`
(`net.IP`), `MAC` (`net.HardwareAddr`) and `ExpiresAt` (`time.Time`). A type
outside this package can implement `IPAllocator` and be passed to
`WithIPAllocator`; `TestIPAllocator_ExternalImplementation` in
`allocator_external_test.go` (package `ipxe_test`) holds that.

### HTTP

```go
type DeviceLookup func(mac string) (*DeviceBootInfo, error)
func NewHTTPServer(cfg *ServerConfig, logger *logging.Logger) *HTTPServer
func (s *HTTPServer) SetDeviceLookup(lookup DeviceLookup, gen *ScriptGenerator)
func (s *HTTPServer) Start(ctx context.Context, bound chan<- struct{}) error
```

`Start` blocks until the context ends. It sends once on `bound`, without
waiting, after its listener is bound; a nil `bound` is allowed. The DHCP and
TFTP servers' `Start` take the same `bound` channel; `Server.Start` runs every
enabled listener concurrently on one channel and closes `Ready()` once all of
them have bound.

`SetDeviceLookup` must be called **before** `Start`: the `/boot/device/` route
is registered only when both `deviceLookup` and `scriptGen` are non-nil at
`Start` time. Setting them afterwards has no effect on an already-running mux.

### Scripts

```go
func NewScriptGenerator(serverAddr string, logger *slog.Logger) *ScriptGenerator
func (g *ScriptGenerator) GenerateScript(info *DeviceBootInfo) string
func (g *ScriptGenerator) GenerateDefaultMenu(entries []BootEntry) string
```

`DeviceBootInfo` fields: `MAC`, `Role`, `Hostname`, `KernelURL`, `InitrdURL`,
`ConfigServerURL`, `BootstrapStrategy`, `ExtraKernelArgs`, `Architecture`,
`BootImageURL`.
`GenerateScript` emits `#!ipxe`, the architecture guard when `Architecture` is
set, then the same bounded-retry boot block `/boot.ipxe` uses (`bootBlock`,
20 attempts): a `kernel` line carrying `platform_config=`, `platform_role=`,
`platform_hostname=` and `bootstrap_strategy=` for whichever fields are
non-empty plus every `ExtraKernelArgs` entry verbatim, then `initrd`, then
`boot`. When `BootImageURL` is set the block loads that signed UKI instead:
`kernel <BootImageURL>` with no arguments and no `initrd` line, then `boot`.
The UKI runs the command line signed into it; under Secure Boot systemd-stub
ignores load options in any case. The bootstrap container sets it for an
installed `diskless-nbd` node
([bootstrap engineering](../bootstrap/engineering.md#the-diskless-nbd-runtime-path)).

iPXE carries no enrollment of its own, on any architecture or boot model.
Every node enrols through the same `enroll-01` or `endorse-01` client: a disk
node in `platformd`'s first boot, a `diskless-nbd` node in the installer,
before it first attaches its export, so it holds the IDevID the export admits
([installer engineering](../installer/engineering.md#enrolling-before-the-attach)).

A `DeviceLookup` returns `ErrDeviceNotFound` for a MAC it has no assignment
for; `/boot/device/<mac>.ipxe` answers that with 404 and any other lookup
error with 500. The route accepts the MAC dashed (iPXE's `${mac:hexhyp}`) or
with colons.

**`ExtraKernelArgs` entries are concatenated with a space and no escaping.**
An argument containing a space becomes two arguments; an argument containing a
newline breaks the script. Callers own the quoting.

`EntriesForArchitecture(entries []BootEntry, arch string) []BootEntry` and
`ClientArchitectures(architecture string) []string` choose entries by
architecture (invariant 16).

`GenerateDefaultMenu` renders a menu from a list of entries; no server route
calls it. `/menu.ipxe` is rendered by the HTTP server.

### ISO

```go
func ExtractBootFiles(isoPath string) (extractDir, kernelPath, initrdPath, modloopPath, kernelArgs string, err error)
```

Creates a temp directory (`ipxe-iso-*`), removes it on error, and returns it to
the caller to remove on success. **A caller that ignores `extractDir` leaks a
directory holding an extracted ISO.**

## 3. Invariants

1. **`Validate` requires at least one boot entry.** An empty `BootEntries`
   slice is `ErrNoBootEntries`, and `NewServer` refuses to construct. A boot
   server with no menu is a misconfiguration, not an empty menu.
2. **`BootEntry.Validate` requires `Name`, `Description`, and at least one of
   `ISOURL`, `Kernel`, `Initrd`.**
3. **DHCP validation is conditional.** `validateDHCP` runs only when
   `EnableDHCP`; it then requires an interface (falling back to
   `ServerConfig.Interface`), a parseable range start and end, and a positive
   lease time, and parses `DHCPSubnetMask` when non-empty. `DHCPGateway` and
   every `DHCPDNS` entry go through `ParseDHCPv4`, which refuses anything that
   is not IPv4 with `DHCPAddressError` (it matches `ErrInvalidConfig`):
   `buildDHCPConfig` uses the same parse, so an IPv6 gateway is refused rather
   than dropped from the offer as a nil `To4()`.
4. **A `Server` is single-use.** A second `Start` on a running server returns
   *"server is already running"*, and a `Start` after the first one has
   returned is refused with *"server has already been started; construct a new
   Server"*: readiness and the first error are one-shot. `running` and
   `started` are `atomic.Bool`s, with a mutex around the transition.
5. **Services start concurrently, and one failure stops them all.** HTTP, TFTP
   and DHCP each run in their own goroutine. `Ready()` closes once every
   enabled listener has signalled its bind. The first service error stops the
   server, and `Start` returns that error after every service has ended, so a
   TFTP or DHCP bind failure is not masked. `WaitForReady` (default 10 s,
   polled every 100 ms) checks only that the HTTP port accepts a connection;
   `Ready()` is the check that covers all three listeners.
6. **The TFTP server fails to start without `ipxe.efi`.** `loadFirmware` treats
   the x86-64 EFI binary as required and `ipxe32.efi` / `undionly.kpxe` /
   `snponly-aarch64.efi` as optional — a missing optional binary logs a
   warning and leaves clients of that architecture unable to boot. A
   `FirmwareOverrides` entry for `ipxe.efi` satisfies it without a download.
7. **Firmware is cached on disk and served from memory.** `loadFirmwareFile`
   reads the cache path first and only downloads on a read failure; the
   in-memory `firmware` map is the read path for TFTP requests, guarded by
   `firmwareMu`. `FirmwareOffline` forbids the download. With a
   `FirmwareSigner`, `storeFirmware` signs an `.efi` binary on its way into
   the map; a signing failure is `FirmwareSignError` and fails startup, since
   an unsigned binary would be rejected by the client anyway.
8. **`bootFilenameForArch` consults the map first, then falls back.** An empty
   string in the map counts as absent.
9. **PXE detection and iPXE detection are different tests.** `isPXEClient`
   matches option 60 with a `PXEClient` or `U-Boot` prefix **or** the mere
   presence of option 93. `isIPXEClient` matches option 77 user class or
   option 60 vendor class equal to `iPXE`.
10. **The reply depends on the client.** `addPXEOptions` gives an iPXE client
    the script URL (`IPXEScript`) as its boot file. Every other PXE client
    gets the boot file for its architecture, the TFTP server, its option 97
    echoed back when it sent one, option 60 set to `PXEClient`, and option 43
    set to `{0x06, 0x01, 0x08, 0xFF}` — `PXE_DISCOVERY_CONTROL` bit 3, then
    the PXE option END. Without options 60 and 43, UEFI firmware loops with
    PXE-E18. A Raspberry Pi bootloader gets option 43 with its own boot
    string (`addRaspberryPiOptions`) and no boot file name.
11. **`GetServerIP` has a fixed precedence**: an IP extractable from
    `ExternalURL`, then `DHCPServerIP`, then a `BindHost` that names one
    address, then the first non-loopback IPv4 address on `Interface`, then the first non-loopback IPv4 on any up, non-loopback
    interface.
12. **The longest matching route wins.** The routes are on an `http.ServeMux`,
    so `/boot/device/` takes a device script before the boot-entry handler on
    `/boot/`, whatever the order of registration. With no `DeviceLookup` wired,
    `/boot/device/…` falls to the boot-entry handler and is a 404.
13. **The `/data/` and `/files/` routes are conditional** on `DataDir` and
    `LocalFilesDir` being non-empty. Setting `DataDir: ""` disables the endpoint
    entirely, and a script that names a kernel under `/data/` then chainloads
    and gets a 404 for the kernel. The same holds for a Pi's HTTP boot: with no `DataDir` the
    EEPROM's `boot.img` request is a 404 and the Pi boots nothing from the
    network. Both `http.Server` timeouts are 30 s, which also bounds how long a
    large `boot.img` may take to transfer.
14. **`/config/*` returns 503 when `InstallsDir` is empty**, because values are
    stored under it. A `DeviceFacing` listener answers 403 first.
15. **`/boot.ipxe` has one shape per configuration.** With a `DeviceLookup`
    wired it first chains `boot/device/${mac:hexhyp}.ipxe`, so a known device
    boots what it was assigned and an unknown one (404) falls through. Then:
    one entry with a kernel and an initrd is booted inline; several entries
    whose architectures are all set and distinct are dispatched by
    `${buildarch}` to per-architecture boot blocks, unattended (an
    architecture with no entry gets the menu); anything else chains the
    menu. Every inline boot, per-device ones included, is the same
    bounded-retry block.
16. **A boot entry with an `Architecture` is served only to that
    architecture.** `EntriesForArchitecture` keeps entries whose
    `Architecture` is empty or equals the iPXE `${buildarch}` the client
    reports (`x86_64`, `arm64`, `i386`); `/menu.ipxe?arch=` filters with it,
    and a single-entry `/boot.ipxe` carries an `iseq ${buildarch}` guard that
    chains to the filtered menu instead of handing an x86 kernel to an arm64
    client.
    An `x86_64` entry is also served to `i386` clients
    (`ClientArchitectures`): a legacy-BIOS server chains `undionly.kpxe`, a
    32-bit iPXE whose `${buildarch}` is `i386`, and boots the 64-bit kernel
    it fetches. An explicit `i386` entry claims `i386` for itself.

## 4. Configuration

`ServerConfig` is a **Go struct, not a YAML surface.** `pkg/ipxe` has no
config-file loader and no environment variable of its own; only the default
firmware cache directory follows the environment (`XDG_CACHE_HOME`, `HOME`,
through `os.UserCacheDir`). Callers construct it: `pkg/bootstrap/container`
from `cmd/pxeboot` flags plus a manifest, `pkg/compute/pxe` and
`pkg/sdn/gateway` from platform config, `testenv.go` from
`DefaultTestEnvConfig`.

| Field | Type | `DefaultServerConfig()` |
|---|---|---|
| `Interface` | string | `""` |
| `BindHost` | string | `""`: HTTP and TFTP bind every interface. The DHCP socket never binds it |
| `HTTPPort` | int | `DefaultHTTPPort` = `8080` |
| `TFTPPort` | int | `DefaultTFTPPort` = `69` |
| `FirmwareDir` | string | `""` → the cache directory (below) |
| `FirmwareUpstream` | string | `""` → `DefaultFirmwareUpstream` = `https://boot.ipxe.org` |
| `FirmwareOffline` | bool | `false`; `true` forbids downloads |
| `TFTPDir` | string | `""`; a directory tree served over TFTP for names outside the firmware set, such as the files a Raspberry Pi bootloader fetches |
| `ExternalURL` | string | `""` → auto-detected by `NewServer` |
| `LocalFilesDir` | string | `/var/lib/ipxe` |
| `InstallsDir` | string | `/data/installs` |
| `DataDir` | string | `""`: `/data/` and `/media/status` serve nothing |
| `DeviceFacing` | bool | `false`; `true` for a listener that booting machines reach: `/config/` and every `/installs/` route, uploads included, answer 403, and `/proxy/` fetches only the configured boot assets and `ProxyAllowedHosts` |
| `ProxyAllowedHosts` | `[]string` | `nil`; ignored unless `DeviceFacing` |
| `UnauthenticatedConfigWrites` | bool | `false`: `PUT /config/mac/…` answers 403. Set by the bootstrap container only |
| `EnableDHCP` | bool | `false` |
| `DHCPInterface` | string | `""` → falls back to `Interface` |
| `DHCPRangeStart` / `DHCPRangeEnd` | string | `""` (**required when `EnableDHCP`**) |
| `DHCPSubnetMask` | string | `DefaultSubnetMask` = `255.255.255.0` |
| `DHCPGateway` | string | `""` (no router option) |
| `DHCPDNS` | `[]string` | `nil` (no option 6) |
| `DHCPLeaseTime` | `time.Duration` | `DefaultLeaseTime` = 1 h |
| `DHCPPort` | int | `DefaultDHCPPort` = `67`; `0` also means 67 |
| `DHCPServerIP` | string | `""` → auto-detected |
| `DHCPRespondToAll` | bool | `false` |
| `DHCPProxyOnly` | bool | `false`; `true` offers boot options without an address, on a segment that already has DHCP |
| `RaspberryPiOption43` | string | `""` → the built-in boot string |
| `TFTPServerName` | string | `""` |
| `BootFilename` | string | `ipxe.efi` |
| `BootFilenameByArch` | `map[uint16]string` | `nil` → `DefaultBootFilenameByArch()` at startup; an **explicit empty map** disables arch-aware selection |
| `FirmwareSigner` | `EFISigner` | `nil`; when set, every `.efi` firmware binary is Authenticode-signed with it before it is served (the on-disk cache stays the upstream bytes) — required for a client whose firmware verifies what it loads, such as U-Boot with the platform's db preseeded |
| `FirmwareOverrides` | `map[string]string` | `nil`; served filename → local file, loaded ahead of the cache and never downloaded; an unreadable entry is `FirmwareOverrideError` at startup. The arm64 iPXE is one (`make ipxe-build`): upstream's halts under U-Boot's polled EFI. So is the db-signed x86-64 one of a netboot media build, served as `ipxe.efi` |
| `IPXEScript` | string | `""` → auto-detected |
| `BootEntries` | `[]BootEntry` | `[]` (**must be non-empty to validate**) |
| `ProxyCACertPool` | `*x509.CertPool` | `nil` → system pool |

`BootEntry`, one element of `BootEntries` (every field is a string and
defaults to `""`):

| Field | Meaning |
|---|---|
| `Name` | Identifier, and the name in `/boot/<name>.ipxe`. Required |
| `Description` | The menu text. Required |
| `ISOURL` | URL of an ISO. The kernel and initrd URLs are derived from it, unless `Kernel` or `Initrd` is itself an `http` or `https` URL. The ISO is not booted as an image |
| `Kernel` | Path or URL of the kernel. An `https` URL is rewritten to go through `/proxy/` |
| `Initrd` | Path or URL of the initrd, rewritten the same way. An entry with only an `Initrd` passes `Validate`, but its boot script answers 500 |
| `Args` | Kernel arguments; `https` URLs in them are rewritten the same way |
| `Architecture` | `x86_64`, `arm64`, `i386`, or empty for every client (invariant 16) |
| `AutoInstall` | Not read by any code; setting it has no effect |

**Readiness.** `Server.Ready()` returns a channel closed once every enabled
listener has bound. Each sub-server binds (`net.Listen`, `net.ListenPacket`,
the DHCP conn factory) *before* it serves, so a bind failure is recorded and
returned from `Server.Start`. The bootstrap container binds its device-script
listener only after `Ready()` closes, so that port answering means every
enabled listener is up.

`DefaultBootFilenameByArch()`:

| Option-93 value | Constant | Filename |
|---|---|---|
| `0x0000` | `archBIOSx86` | `undionly.kpxe` |
| `0x0006` | `archEFIx86` | `ipxe32.efi` |
| `0x0007` | `archEFIx64` | `ipxe.efi` |
| `0x0009` | `archEFIBC` | `ipxe.efi` |
| `0x000b` | `archEFIAArch64` | `snponly-aarch64.efi` |
| `0x0016` | `archUBootARM64` | `snponly-aarch64.efi` |

`0x000b` is the RFC 4578 EFI AArch64 client; `0x0016` is IANA's "ARM 64
U-Boot", which a stock U-Boot sends. The platform's own U-Boot builds send `0x000b`
(`build/docker/uboot-builder/configs/common-efi.config`). A request with no
option 93 whose vendor class is `U-Boot.armv8` is treated as `0x000b` too, and
`isPXEClient` accepts a `U-Boot` prefix beside `PXEClient`.

The binary behind `snponly-aarch64.efi` must be the platform's own build
(`build/docker/ipxe-builder`, served through `FirmwareOverrides`), not the
upstream download the name defaults to: iPXE's EFI nap is WFI, U-Boot's EFI
timers fire only inside boot-service calls, so upstream's binary halts at
its banner with the vCPU idle. The platform build selects `NAP_NULL` and is
otherwise upstream's snponly configuration.

The same builder makes `bin-x86_64-efi/ipxe.efi` from the same source and
overrides. `pkg/diskimage/netboot` refuses a file that is not an x86-64 EFI
application (`NotX86_64EFIError`), signs it with the db key and writes
`firmware/ipxe.efi`; the bootstrap container receives its path as
`BOOTSTRAP_X86_64_IPXE`, which becomes
`pxeboot --firmware-override ipxe.efi=<path>`.

Other constants: `readyCheckInterval` 100 ms, `defaultReadyTimeout` 10 s,
`tftpTimeout` 5 s, `httpTimeout` 60 s, HTTP `ReadTimeout` / `WriteTimeout` 30 s,
proxy client timeout 5 min, `maxInstallLogUploadBytes` 16 MiB,
`maxConfigValueBytes` 256 KiB.

Firmware sources, relative to `FirmwareUpstream` (default
`https://boot.ipxe.org`): `x86_64-efi/ipxe.efi`, `i386-efi/ipxe.efi`,
`undionly.kpxe`, and `arm64-efi/snponly.efi` (served as
`snponly-aarch64.efi`). Downloads are cached in `FirmwareDir`; when that is
empty, in `<user cache dir>/go-trusted-platform/firmware/`, or in
`/var/cache/go-trusted-platform/firmware/` for a process with no user cache
directory.

`DefaultTestEnvConfig()` builds an isolated bridge: `pxe-br` /
`tap-pxe-client`, subnet `198.51.100.0/24`, server and gateway `198.51.100.1`,
DHCP range `198.51.100.100`–`198.51.100.200`, DNS `8.8.8.8`, ports 8080 and 69,
`LocalFilesDir` `/var/lib/ipxe`. `TestEnvConfig.Validate` rejects a server IP or
either range endpoint outside the subnet, and an interface name over the
kernel's 15 characters. The environment's DHCP server is the one `Server`
builds — the UDP socket with `SO_BROADCAST`, the per-architecture
bootfile map — and answers every client (`RespondToAll`), because on its
isolated bridge it is the only DHCP server and the booted OS's own client
needs a lease too. `FirmwareSigner`, `FirmwareOverrides`, `TFTPDir`,
`DataDir` and `ProxyDHCP` pass through to the `ServerConfig`.

## 5. Error semantics

Sentinels (`errors.go`): `ErrNoServerIP`, `ErrNoAvailableIPs`,
`ErrInvalidConfig`, `ErrDeviceNotFound`, `ErrFirmwareNotFound`,
`ErrInvalidInterface`, `ErrInvalidIPRange`, `ErrInvalidPort`,
`ErrInvalidBindHost`, `ErrNoBootEntries`, `ErrInvalidBootEntry`,
`ErrLeaseNotFound`, `ErrLeaseExpired`.

Structured: `ErrIPAMAllocationFailed{PoolID, MAC, Cause}`,
`ErrIPAMInvalidIP{IP, Reason}`, `ErrIPAMReleaseFailed{IP, MAC, Cause}`,
`ErrIPAMRenewFailed{IP, MAC, Cause}` — the first, third and fourth implement
`Unwrap() error` — and, one per failure they name, `SocketOptionError`,
`DHCPAddressError`, `ErrMediaScanFailed`, `ErrMediaWatcherUnhealthy`,
`ErrFirmwareUnavailable`, `FirmwareSignError`, `UnknownPeerError`,
`FirmwareOverrideError` and `TFTPPathError`.

Wrappers: `MessageError{Msg}`, `WrappedError{Msg, Err}` with `Unwrap() error`,
and `SentinelCauseError{Sentinel, Cause}` with
`Unwrap() []error{Sentinel, Cause}` — so `errors.Is(err, ErrInvalidConfig)` and
`errors.As` on the cause both work on the same value. This is the package's
dominant error shape: nearly every validation failure is a
`SentinelCauseError` pairing a sentinel with a `MessageError` describing the
field.

### Fail-closed and fail-open paths

| Path | Behaviour | Closed / open |
|---|---|---|
| `NewServer` with a nil or invalid config | Refuses to construct | **closed** |
| `Validate` with no boot entries | `ErrNoBootEntries` | **closed** |
| `Validate` with an unresolvable `Interface` | `ErrInvalidInterface` | **closed** |
| TFTP with `ipxe.efi` unavailable | `Start` fails | **closed** |
| TFTP with `ipxe32.efi`, `undionly.kpxe` or `snponly-aarch64.efi` unavailable | Warns, starts anyway | **open** — clients of that architecture are offered a file the server does not have |
| TFTP request for a name outside the firmware set | Served from `TFTPDir` when that is set; otherwise `ErrFirmwareNotFound` wrapped in `SentinelCauseError` | **closed** |
| Firmware missing with `FirmwareOffline` | `ErrFirmwareUnavailable`; fatal for `ipxe.efi`, a warning for the others | **closed** for `ipxe.efi` |
| `/proxy/…` with a non-HTTPS scheme | 400 | closed on scheme |
| `/proxy/https/…` destination | TLS verified; loopback, private, link-local, multicast, unspecified and shared-address destinations are refused (`proxyDestinationBlocked`) unless the URL is exactly a configured boot asset, and a `DeviceFacing` listener refuses any URL that is neither a configured boot asset nor on `ProxyAllowedHosts` | closed |
| `/proxy/https/…` redirect chain | At most 5 hops, each `https` and dialled through the destination guard; a sixth hop is a 502 before it is fetched | closed |
| `/config/mac/…` malformed path or `..` | 400 | closed on shape |
| `PUT /config/mac/…` | 403, unless the listener set `UnauthenticatedConfigWrites` (bootstrap container only); config reads and every `/installs/` route are 403 on a `DeviceFacing` listener too | closed on platformd's PXE listener |
| `/installs/…` upload over 16 MiB | 413 | closed |
| `/installs/…` upload | Written via `.partial` + atomic rename | closed on partial reads |
| DHCP request from a non-PXE client | Ignored unless `DHCPRespondToAll` | **closed by default** |
| DHCP packet with an empty or all-zero `chaddr` | Ignored before dispatch; no lease, no reply | closed |
| A service fails | The first error stops the server, and `Start` returns it | closed |

## 6. Persistence

| What | Where | Notes |
|---|---|---|
| DHCP leases (in-memory allocator) | process memory | lost on restart |
| DHCP leases (IPAM allocator) | the platform IPAM | `SyncFromIPAM(ctx)` rebuilds the local view |
| Install logs | `<InstallsDir>/{hostname}/{filename}` or `<InstallsDir>/mac/{mac}/{filename}` | 16 MiB cap, `.partial` + rename |
| Per-MAC config values | `<InstallsDir>/config/mac/{mac}/{key}` | 256 KiB cap, plain bytes, no interpretation |
| iPXE firmware | `FirmwareDir`, else `<cache dir>/go-trusted-platform/firmware/` | 0755 dir, 0644 files |
| Extracted ISO boot files | `os.MkdirTemp("", "ipxe-iso-*")` | caller removes |

**Path shape is the compatibility contract.** `{mac}` is lowercase hex with
dashes, 12–17 characters (`configMACPathRegexp`); `{key}` is
`[a-z0-9][a-z0-9._\-]{0,64}`. `autoinstall.sh` and the bootstrap orchestrator
both hard-code these shapes, so changing the regex breaks both ends at once.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/ipxe/*_test.go` | Config validation and defaults, DHCP packet construction and option handling, arch→bootfile mapping, raw-conn framing, TFTP handler, every HTTP route, script generation, allocator behaviour, ISO extraction |
| Integration | `test/integration/ipxe/`, `make integration-test-ipxe` (`-dhcp` runs only the DHCP tests, `-local` runs without the container and needs root) | The real server in process on `127.0.0.1`, no VM and no outside network: HTTP routes, TFTP downloads, and DHCP DISCOVER/OFFER and REQUEST/ACK over loopback. `TestMain` points `FirmwareUpstream` at a local fixture server (each file is compared byte for byte after TFTP) and `ProxyCACertPool` at a local TLS upstream for `/proxy/https/`. `TestIPXEDHCPToHTTPChain` follows the DHCP answer: the non-iPXE boot file over TFTP, then the iPXE URL → `boot.ipxe` → menu → entry script. The runner sets `IPXE_DHCP_ENABLED=1`, `TestMain` starts DHCP on `lo` at a free UDP port, and a DHCP test fails without it. Nothing in the suite skips; a setup failure fails the run |
| End to end | `platformctl iso test pxe` | Real network boot of a real ISO, **requires root** |
| End to end, aarch64 | `test/integration/netboot/`, `make integration-test-netboot` | QEMU virt booted from the platform's U-Boot (`-bios`) on the harness bridge: DHCP arch `0x000b` → signed `snponly-aarch64.efi` → per-architecture script → signed kernel + initrd → Alpine; the stand-in for a Raspberry Pi from U-Boot onward |

Seams for fault injection:

- `PacketConnFactory` — `WithPacketConnFactory` or `SetConnFactory` substitutes
  the DHCP socket without a network.
- `IPAllocator` — `WithIPAllocator` or `SetAllocator`; `GetLease` returns the
  exported `*Lease`, so a fake can live outside the package (§2).
- `DeviceLookup` — a plain func, so a test supplies a table.
- `ServerConfig.ProxyCACertPool` — point the proxy at a test CA.
- `TestEnv` — `NewTestEnv` / `Setup` / `Start` / `Stop` / `Cleanup` builds and
  tears down the whole isolated network.
- `dhcp_rawconn_stub.go` — the package compiles and unit-tests on non-Linux.

## 8. Observability

- **Every HTTP request is logged.** `loggingMiddleware` wraps the mux and emits
  method, path, status, duration and remote address. That log is the fastest way
  to answer "did the client actually ask for the kernel?".
- **DHCP logs at start** with interface, server IP and range; per-request
  decisions (message type, client MAC, boot file chosen, address assigned) are
  logged as the request is handled.
- **TFTP logs** the read request, the remote address and the byte count, and
  warns on an unknown filename.
- **Firmware provenance is logged**: "Loaded firmware from cache" with the path,
  or "Downloading firmware" with the URL. If you are debugging a boot that
  behaves unexpectedly, check which of the two you got.
- `GET /health` is the liveness endpoint.
- There are **no metrics** in this package — no counters for leases issued,
  boot files served, or proxy fetches. A deployment that needs them derives
  them from the request log.
- **Do not log the contents of `/config/mac/{mac}/installer.yaml`.** The merged
  per-node installer config can contain a LUKS passphrase, a root password and
  EAB credentials. The current handler logs only the path, which is correct.

## 9. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/provisioning/`](../provisioning/) — the PXE control plane and its transport matrix
- [`docs/installer/`](../installer/) — what the booted kernel does next
- [`docs/daemon/api.md`](../daemon/api.md) — the platform transport model
