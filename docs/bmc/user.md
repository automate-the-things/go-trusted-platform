# BMC — Using It

> **Status: NORMATIVE** · Scope: operator tasks for `platformctl bmc` and the BMC REST surface · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> Working with BMCs, in the order you do it. Internals are in
> [engineering.md](engineering.md). All hosts below are placeholders.

---

## What this is

A baseboard management controller is a small computer inside your server that
stays powered whenever the server has mains. Through it the platform can power
the machine on and off, choose what it boots from, mount an installer image,
read temperatures and fan speeds, and watch the serial console — all with no
operating system on the host.

That also makes the BMC the most valuable account in your rack. Whoever holds
its credentials can boot anything they like on the machine. Most of what follows
is about taking that credential and that TLS identity away from the vendor
defaults and putting them under the platform's control.

---

## Prerequisites

1. **Network reachability.** IPMI is UDP `623`. Redfish and vendor CGI are HTTPS
   `443`. **You will need both**, even for a profile configured as IPMI: virtual
   media has no IPMI equivalent, so the platform quietly opens an HTTPS
   connection to the same host on 443 for it. It does not when the profile has
   a port other than 623 or 443: use a Redfish profile for such a controller.
   The HTTPS side must speak TLS 1.3; the platform refuses a BMC that offers
   only older versions.
2. **A BMC account.** Username and password. Do not put the password on a
   command line; use `--bmc-pass-file` with the file at mode `0600`, or a
   `kms://` reference in configuration.
3. **A decision about TLS trust.** The BMC's certificate is self-signed until
   you enroll it. You either pin its public key (`--bmc-pin`), supply a CA
   bundle (`--bmc-ca-file`), or confirm the fingerprint interactively.
   Non-interactive commands must pin — there is no "skip verification" option.
4. **A device profile**, for anything that runs through `platformd`. Every
   daemon-mode command takes `--profile-id`, and the profile is where the BMC's
   address and credentials live.

---

## Two ways to talk to a BMC

| | Daemon mode | Standalone mode |
|---|---|---|
| Selected by | `--server-url` + `--profile-id`, or the `platformctl` context | `--bmc-host` |
| Credentials from | The device profile | `--bmc-user` + `--bmc-pass-file` |
| Access check | `bmc:*` scopes on your platform identity | The BMC's own account only |
| Persistence | Yes | **No** |
| Use it for | Everyday operations | Bootstrap, one-off recovery, hardware you have not enrolled yet |

**Do not mix them.** The power, boot-device, virtual-media, sensor,
system-info and mac commands reject both flag sets together, and reject neither. The
`cert` and `user` commands run standalone whenever `--bmc-host` is set.

`bmc console` takes `--profile-id` or `--bmc-host`, not both. Three commands are daemon-only: `bmc provision`, `bmc enroll` and `bmc cert restore`.

The commands that take `--server-url` identify you by a client certificate:
pass `--client-cert`, `--client-key` and `--ca-cert`, or set
`PLATFORM_CLIENT_CERT`, `PLATFORM_CLIENT_KEY` and `PLATFORM_CA_CERT`. The
examples below assume the environment variables are set.

---

## First contact with a new BMC

You have a machine, an IP, and vendor default credentials.

```bash
platformctl bmc cert get \
    --bmc-host bmc.example.com \
    --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass"
```

On a terminal this prints the certificate it found and asks whether you trust
it:

```
BMC TLS certificate at bmc.example.com:443:
  Subject:    CN=...
  Issuer:     CN=...
  Not After:  <expiry>
  SPKI pin:   <spki-sha256-hex>

Do you trust this certificate? [yes/no]:
```

Answer `yes` and it reconnects — properly verified against that pin — then tells
you the value to pass next time. **Save that pin.** Everything scripted needs
it:

```bash
platformctl bmc power-status \
    --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" \
    --bmc-pin <spki-sha256-hex>
```

The same command with no terminal and no pin fails rather than trusting
whatever answers. That is deliberate.

Learn what the machine is:

```bash
platformctl bmc system-info --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" --bmc-pin <spki-sha256-hex>

platformctl bmc mac --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" --output json
```

`bmc mac` gives you the host NIC MAC addresses **before the machine has ever
booted an operating system**, which is what a PXE reservation needs. On
Supermicro-family hardware it uses a vendor-specific IPMI command, because the
standard Redfish list is empty on that firmware.

---

## Everyday operations

Once a device profile exists, everything is `--profile-id`.

```bash
platformctl bmc power-status  --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc power-on      --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc power-off     --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc power-reset   --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc power-cycle   --server-url https://platform.example.com:8443 --profile-id 42

platformctl bmc sensors       --server-url https://platform.example.com:8443 --profile-id 42
platformctl bmc system-info   --server-url https://platform.example.com:8443 --profile-id 42
```

The `Health` line of `system-info` shows at a glance whether the server is
healthy: `ok`, `warning`, `critical`, or `unknown` when the controller does not
say. For `warning` or `critical`, `bmc sensors` lists the status of each sensor.

`power-off` is a hard shutdown — the equivalent of holding the button, not of
asking the OS to shut down. `power-cycle` is off then on. `power-reset` is the
reset button.

---

## Installing an operating system out of band

The sequence is: mount the image, tell the machine to boot from it, restart.

```bash
platformctl bmc mount-iso --server-url https://platform.example.com:8443 \
    --profile-id 42 --iso-url https://images.example.com/installer.iso

platformctl bmc set-boot-device --server-url https://platform.example.com:8443 \
    --profile-id 42 --device cdrom --persistent

platformctl bmc power-reset --server-url https://platform.example.com:8443 --profile-id 42

platformctl bmc media-status --server-url https://platform.example.com:8443 --profile-id 42
```

Three things people get wrong here.

**`--device` takes a short list, and it is not the same list the API takes.**
Through the daemon, use `pxe`, `disk` or `cdrom`. The command also lets `bios`
through, but the daemon refuses it, and it refuses `virtual_media` and `none`,
which the API accepts. To clear a boot override with `none`, use standalone
mode, REST, gRPC or MCP.

**`--persistent` is advisory on some hardware.** On Supermicro boards and the
VeloCloud EDGE840 the platform always requests a *continuous* override
regardless of the flag, because that firmware erases a one-shot override before the BIOS reads it — the node
would boot from disk and you would watch an install that never started. The
bootstrap orchestrator clears the override explicitly when it finishes; if you
set one by hand, clear it by hand.

**A PXE boot fails on a Supermicro board whose Redfish port is not 443.** The
board needs an IPMI command for it, and the platform does not send the account to
port 623 of that address, because another controller can answer there. The
platform reports the refusal instead of a boot that the firmware would ignore.
Use an IPMI profile or virtual media for such a board.

**Virtual media needs HTTPS to the BMC even on an IPMI profile.** If mounting
fails while power control works, check that port 443 is reachable, not port 623.
In standalone mode pass `--bmc-protocol redfish` for the media commands:
`--bmc-pin` and `--bmc-ca-file` apply to a Redfish connection, so with
`--bmc-protocol ipmi` the HTTPS side trusts only the system roots and refuses a
self-signed BMC certificate.

Clean up when you are done:

```bash
platformctl bmc unmount-iso --server-url https://platform.example.com:8443 --profile-id 42
```

---

## Watching a machine boot

Through `platformd`, with the device profile:

```bash
platformctl bmc console --profile-id 42
```

You need the `bmc:console` scope. The BMC password stays in `platformd`, and the
audit trail records the session. A machine has one console session at a time, so
a second one is refused.

Directly, without `platformd`:

```bash
platformctl bmc console \
    --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" \
    --bmc-protocol ipmi
```

`Ctrl+]` disconnects. Your terminal is in raw mode until then, so `Ctrl+C` goes
to the remote machine.

Capture instead, when there is no terminal:

```bash
platformctl bmc console --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" --bmc-protocol ipmi \
    --log-file /var/log/sol-node-01.log
```

The file is created with mode `0600`, and an existing file is overwritten.
`Ctrl+C` stops the capture.

Drive a recovery without a human, one line at a time:

```bash
platformctl bmc console --bmc-host bmc.example.com --bmc-user ADMIN \
    --bmc-pass-file "$XDG_CONFIG_HOME/platform/bmc.pass" --bmc-protocol ipmi \
    --log-file recovery.log \
    --send 'reset\r' \
    --send 'boot\r'
```

`--send` is repeatable, with 500 ms between sends by default — firmware command
prompts drop bytes that arrive faster than they echo. Escapes are `\r`, `\n`,
`\t`, `\\`, `\e` and `\xNN`; anything else is rejected rather than silently sent
as literal text.

`--send-break` sends a single serial break and exits, which is often enough to
unstick a firmware menu.

`--log-file`, `--send` and `--send-break` work the same with `--profile-id`.

The console needs a transport that carries a stream in both directions: `unix`,
`grpc` or `embedded`. If your context uses `rest`, `quic` or `mcp`, the command
says so and does not connect; add `--transport grpc` and the gRPC address in
`--server`.

---

## Making the BMC trustworthy: enrollment

Enrollment is what turns "some BMC we found" into a platform identity. It
captures the factory certificate as evidence, issues and installs a
platform-signed replacement, stores the credentials, registers the host in
internal DNS, and publishes DANE records so nothing has to trust-on-first-use
again.

```bash
platformctl bmc enroll --profile-id 7
```

Keep the evidence:

```bash
platformctl bmc enroll --profile-id 7 --backups-dir <install-dir>/backups
```

That writes three files under `<install-dir>/backups/<hostname>/bmc/`, directory
`0700`, files `0600`:

| File | What it is |
|---|---|
| `factory-cert.pem` | The certificate the BMC shipped with |
| `factory-cert.json` | Its subject, issuer, serial, validity, and both SHA-256 fingerprints, with a capture timestamp |
| `enrollment.json` | Every ceremony step and its outcome |

You can also set `PLATFORMCTL_BACKUPS_DIR` instead of the flag. Without either,
a notice goes to stderr and nothing is saved.

**The backup is evidence, not a spare key.** The platform never held the factory
certificate's private key, so it can never put that certificate back. What the
backup proves is what the machine's identity was on the day you adopted it.

Override individual steps for one run:

```bash
platformctl bmc enroll --profile-id 7 --rotate-password --dane-publish
```

**A flag you do not pass is not "off".** The four override flags are
three-state: omit one and the profile's stored setting applies. That is why
there is no `--no-dns-register` — pass `--dns-register=false` if you actually
mean to turn it off for this run.

Read the result. Every step reports its own outcome, in this order:
`trust`, `factory-cert`, `credentials`, `replace-certificate`, `dns-register`,
`dane-publish`, `device-stamp`.

A skipped step is reported as `ok` with the reason, so a partial ceremony is
still a complete record. **If `dane-publish` fails, the certificate is already
installed** — DNS was simply unavailable. Re-run enrollment once DNS is back;
nothing is broken in the meantime.

### One address, several controllers

A controller is an address and an HTTPS port. When port forwarding puts several
BMCs behind one address, give each its own profile and its own device. The
account of the controller on the standard port is stored as `bmc/<address>`, any
other as `bmc/<address>:<port>`. An IPMI profile on port 623 is the controller on
443 and shares its account. A Redfish profile on port 623 is a controller of its
own.

An IPMI profile on a UDP port other than 623 is also a controller of its own. Its
account is stored as `bmc/<address>:udp-<port>`, so a Redfish profile on the same
port number has another account. The platform does not know the HTTPS port of such
a controller and refuses its certificate operations, enrollment with a certificate
included. Use a Redfish profile of the controller for them.

Older releases stored every account as `bmc/<address>` and recorded neither the
account's controller nor the port of an enrolled device. After an upgrade, the
platform cannot tell which controller such a record belongs to when a profile or
an enrollment puts a controller on another port at that address. It then refuses
the stored account for every controller at the address, and refuses to guess the
enrolled device, with an error that says so (REST `409`, gRPC
`FailedPrecondition`). Nothing is sent to a BMC. The steps below record
the controller with its account, which settles it for good. An address with one controller on the standard port needs no action.

To upgrade such an address:

1. Find out which account each controller accepts, for example with a standalone
   command against each port. Enter that account in the controller's profile.
2. Delete the ambiguous account. This also removes its history, so note it
   first if you still need it:

   ```bash
   platformctl kms secrets delete bmc/192.0.2.10
   ```

3. Enroll each controller again and name its device:

   ```bash
   platformctl bmc enroll --profile-id 7 --device-id 20
   platformctl bmc enroll --profile-id 8 --device-id 21
   ```

An enrollment that fails after its `credentials` step has already stored the
account with its controller, so repeat only that enrollment. Do this while the
profiles of all controllers at the address exist. If the profile of
the controller on the other port was deleted before the upgrade, nothing shows
the platform that the address was shared, so delete `bmc/<address>` yourself.

Older releases also published the TLSA records of every controller under port 443.
When you enroll a controller on another port again, the platform remembers the
certificate it had there, and `cert restore` later removes the record of that
certificate. A record under port 443 that belongs to no enrolled controller the
platform knows is left in place, and the restore names it in its
`dane-unpublish-legacy` step. Delete it if it is not of the controller on port 443.
If it is, for example because that controller's certificate was renewed since its
enrollment, enroll that controller again. Then run the restore again.

---

## Certificates afterwards

```bash
platformctl bmc cert get    --profile-id 42
platformctl bmc cert status --profile-id 42
platformctl bmc cert get    --profile-id 42 --output json
```

`get` and `status` show the same thing — subject, issuer, serial, validity,
days remaining, SANs, fingerprint. `status` is the name to use in monitoring.

Renewal is automatic once `certificate:` and `key:` are configured for the node:
the platform registers a recurring renewal job pinned to that node and updates
the DANE records around each deployment, publishing the new record *before* the
new certificate goes on so validators never see one with no matching record. The
validity window comes from `certificate.valid`. You should not normally need to
intervene.

To install a certificate you obtained yourself:

```bash
platformctl bmc cert replace --profile-id 42 \
    --cert <install-dir>/certs/bmc.pem \
    --key  <install-dir>/certs/bmc-key.pem
```

The BMC restarts its web server afterwards; expect a few seconds of
unavailability.

To undo enrollment:

```bash
platformctl bmc cert restore --profile-id 42 --factory
```

`--factory` is required and has no shorthand. Restore tells the BMC to generate
a fresh self-signed certificate, deletes the platform's pin, removes the DANE
records and clears the enrollment record. It is not reversible without
re-enrolling, and it does **not** reinstall your backup. Read its steps: one that
is not `ok` names what is left to do.

---

## BMC accounts

```bash
platformctl bmc user list --profile-id 42
platformctl bmc user list --profile-id 42 --output json

platformctl bmc user create --profile-id 42 --username operator1 --role operator
platformctl bmc user update-password --profile-id 42 --username operator1
platformctl bmc user update-access   --profile-id 42 --username operator1 --role administrator
platformctl bmc user delete --profile-id 42 --username operator1
```

Roles: `administrator`, `operator`, `user`, `callback`, `no-access`.

**There is no `--password` flag, on purpose.** `create` and `update-password`
prompt on stderr. A password passed as an argument shows up in `ps` output and
in shell history.

If a slot matters — some hardware reserves slots 1 and 2 — `create` takes
`--slot`; `0` lets the BMC assign one. `--channel` defaults to `1`, the usual
dedicated-NIC LAN channel.

To disable an account without deleting it, use the API:
`POST /api/v1/bmc/{profileID}/users/{slot}/disable`, and `/enable` to turn it
on again. The platform refuses to disable the account it uses itself. There is
no `platformctl` command for this.

---

## Adding hardware the platform has not seen before

Boards deviate, and the platform keeps every deviation in one table rather than
scattered through the code. If a new board misbehaves in one of the known ways —
SOL streams nothing, virtual media will not mount, a boot override is ignored,
certificate upload is rejected — the fix is usually one entry in that table
rather than a code change. Confirm the symptom first with the per-run overrides
(`--sol-instance`, an explicit `backend:` in config), then ask for the entry.

Supermicro, Dell, HPE, Aspeed-based boards, the VeloCloud EDGE840 and Raspberry
Pi already have entries. Anything else falls back to conservative standards-compliant
defaults, which is correct for most modern server hardware and wrong for X10-era
Supermicro.

---

## Troubleshooting

**"invalid configuration for certificate.acme.challenge" at daemon start.**
BMC certificates must use the `dns-01` ACME challenge. BMCs sit on isolated
management networks that ACME servers cannot reach, so `http-01` can never
succeed. The platform refuses to start with a policy that cannot work, rather
than failing at the first renewal months later. Set `challenge: dns-01`.

**"certificate and key must both be set or both be absent."**
BMC TLS management is on or off, not half on. Configure both blocks or neither.

**"backend is only valid when certificate and key are configured."**
You named a certificate backend without configuring certificate management.
Remove `backend:` or add the `certificate:`/`key:` blocks.

**"auto-cert resolved to smc-cgi ... but CGI fallback is disabled pending
hardware validation."**
The platform detected Supermicro hardware whose certificate path is the legacy
vendor CGI endpoint, and that path is gated until it has been validated against
real firmware. Either set `allowcgifallback: true` after validating, or pin
`backend: smc-cgi` explicitly — pinning bypasses the gate. The gate is against
*silently* choosing that path, not against using it.

**"no factory registered for backend ... (missing side-effect import?)."**
A build that needs the Supermicro CGI backend was compiled without importing the
package that registers it. This is a build defect, not a configuration problem.

**Certificate operations behave as if unmanaged, and the logs never mention
`autocert: resolved backend`.**
That line is emitted once per BMC on first probe. Its absence means the
certificate manager was never constructed — check that both `certificate:` and
`key:` are populated.

**The console connects and logs zero bytes.**
Almost always the wrong SOL payload instance. Some boards route serial output to
instance `0x02` instead of the usual `0x01`, and activating the wrong one
*succeeds* — the BMC accepts the command and then streams nothing. Try
`--sol-instance 2` with `--bmc-host`. If that fixes it, the board needs a quirk entry so nobody
has to discover it again.

**A node ignores the boot override and boots from disk anyway.**
Known X10 ATEN behavior: the firmware erases a one-shot override before POST.
The platform requests a continuous override on affected boards automatically. If
you are on hardware without an entry, the symptom is the tell.

**TLS handshake or certificate-verification failures against the BMC.**
There is no way to skip BMC certificate verification, and that is the design.
Supply `--bmc-pin` (get it from `bmc cert get` on a terminal) or
`--bmc-ca-file`. The two are mutually exclusive.

**"... does not speak TLS 1.3; a peer without TLS 1.3 is refused."**
The BMC's web server offers only older TLS versions. No flag or setting lowers
the minimum. Update the BMC firmware to a release with TLS 1.3. IPMI power,
boot-device, sensor and console commands do not use TLS and still work with
`--bmc-protocol ipmi`.

**"bmc: password file `<path>` has insecure mode `<mode>` (require 0600 or stricter)."**
`--bmc-pass-file` requires mode `0600` or stricter. `chmod 600` it. The file is
not read until it is.

**Everything returns HTTP 500 with a message about the BMC.**
A powered-off BMC, an unreachable one, and a wrong password all return `500`, so
they look the same by status code. Read the `error` string in the response body — it carries the real
cause.

**HTTP 403 on a BMC route.**
Your identity does not hold the scope the operation needs, or does not belong to
the system tenant. See [api.md](api.md) §8 for the scope of each operation.

**HTTP 404 on every operation for a profile that exists.**
`404` also covers "the profile has no BMC section" and "the daemon has no device
profile service wired". Check that the profile actually carries a `bmc:` block.

**`platformctl bmc provision` returns an error about the baremetal service.**
Orchestrated provisioning is not wired in a stock daemon build. Use the
mount-ISO / set-boot-device / reset sequence above, or the bootstrap workflow.

**An operation says that the credential is uncertain.**
A password rotation did not finish, so the platform keeps the old and the new
password. The next operation on that BMC tries the old one and, if that is refused,
the new one, keeps the one that works and carries on; you do nothing. A BMC that cannot be reached changes
nothing: the operation fails with the connection error and the next one tries
again.

If the BMC refuses both passwords, every operation on it answers `409`
(`FailedPrecondition` on gRPC) and nothing signs in again, so the account is not
locked out. The event stream shows an event with the source `bmc.credential` that
names the machine and the state `refused`. Find out which password the BMC
accepts, or set a new one at its console, then change the stored credential
(`bmc/<address>`), or delete it to use the account in the device profile. No
restart is needed. A restart of the daemon tries each stored password once more.

**A command works standalone and fails through the daemon, or vice versa.**
The two paths resolve credentials and TLS trust completely differently.
Standalone uses your flags; daemon mode uses the device profile and the
platform trust chain. A profile with stale credentials fails only in daemon
mode.

**A profile's credentials changed and the daemon still uses the old ones.**
The next operation reads the profile and the stored account again, so no restart
is needed. But an account stored by enrollment replaces the profile's: change or
delete the stored one (`bmc/<address>`, or `bmc/<address>:<port>` for a port
other than 443, or 623 with IPMI; `bmc/<address>:udp-<port>` for IPMI on a port
other than 623).

---

## Things worth knowing before you rely on them

**Every BMC operation needs a scope.** `bmc:read` observes, `bmc:write` powers on
and sets the boot device, `bmc:power` powers off, resets and cycles, `bmc:media`
mounts images, `bmc:console` opens the serial console, and `bmc:admin` changes
certificates and accounts, enrolls and provisions. REST, gRPC, QUIC and MCP check the same scopes. `bmc:media`,
`bmc:power`, `bmc:console` and `bmc:admin` are close to physical access, so restrict who holds
them. The full table is in [api.md](api.md) §8.

**`--transport embedded` reaches only the SDK-path verbs** (`cert`, `enroll`,
`user`), through a `platformd` hosted in the `platformctl` process. If you need
to work without a daemon at all, that is what standalone mode is for.

**MCP clients reach every BMC operation gRPC does, except the serial
console** ([api.md](api.md) §2.1). That includes
`platform_bmc_create_user` and `platform_bmc_set_user_password`, whose
arguments carry the password, and `platform_bmc_replace_web_certificate`, whose
arguments carry the private key. Grant `bmc:admin` to an AI or MCP client only
if it should hold those.

**Standalone mode leaves no trace in the platform.** No audit log, no persisted
state.
Use it for bootstrap and recovery, not as a habit.

---

## Where to go next

- [cli.md](cli.md) — every verb and flag, with exact defaults
- [api.md](api.md) — every capability on every transport, and the gaps
- [architecture.md](architecture.md) — why it is shaped this way
- [engineering.md](engineering.md) — types, errors, invariants, tests
- [`docs/bmc/architecture.md`](architecture.md#bmc-tls-certificates) — the certificate lifecycle end to end
- [`docs/bootstrap/`](../bootstrap/) — where enrollment fits into node bring-up
- [`docs/device/`](../device/) — device templates and profiles
