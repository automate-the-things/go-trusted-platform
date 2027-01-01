# Bootstrap — Remote deploy over QUIC

> **Status: NORMATIVE** · Scope: the deployer's remote transports, the `deploy-agent` binary and its `deployer.*` keys in `bootstrap.yaml` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

The deployer stages ISO images, container tarballs and config files on a
deploy target and runs commands there. It does that over one of two
transports, which `deployer.transport` selects: SSH (`deployer.SSHClient`),
the default, or QUIC to the deploy agent
(`pkg/bootstrap/deployer/quicagent`), the default in a FIPS process and the
only transport allowed there.

## Decided, not built yet

The deployer host is reached by the deploy agent only (the project owner's decision,
company rulings 2132, 2413 and 2414). [Plan 4523](../plans/4523.md) builds it:

- The agent serves a fixed list of named steps. No request carries a command.
- The agent listens for a stated time while a site is set up, and not after it.
- The agent comes in a signed package of the platform's, installed at the host's
  own console.
- The SSH transport and its keys in `bootstrap.yaml` leave once this way has
  passed its acceptance test. Until then both transports work as this page says.

## The seam

`pkg/bootstrap/deployer/types.go` exports two interfaces:

| Interface | Methods | Used by |
|-----------|---------|---------|
| `RemoteStager` | `Run`, `CopyFileStream` | the netboot media stager |
| `RemoteHost` | `RemoteStager` plus `Connect`, `Close`, `StatRemote` | the ISO stager |

`deployer.SSHClient` and `quicagent.Client` both satisfy `RemoteHost`
(compile-time assertions in each package). The package-private
`remoteHost` (`netboot_media.go`) and `remoteISOClient`
(`pkg/bootstrap/iso_stager.go`) are aliases of these interfaces, so the
callers take either transport without change.

## The agent

`quicagent.Server` runs on the deploy target; `quicagent.Client` runs in the
deployer.

- **Transport:** QUIC (quic-go), ALPN `gtp-deploy-agent/1`.
- **TLS:** TLS 1.3 only, both ends. The agent requires and verifies a client
  certificate against its `ClientCAs` (`tls.RequireAndVerifyClientCert`);
  the client verifies the agent against its `RootCAs`. A client whose
  certificate does not verify is refused at the handshake, before any
  operation runs.
- **Named deployers only.** A client certificate that chains to the
  agent's `ClientCAs` is not enough: its leaf must carry one of the agent's
  deployer names (`-deployer`) as a DNS SAN, or the agent refuses the
  connection (`quicagent.ErrDeployerNotAllowed`) before it accepts a stream.
  `NewServer` with no names is `ErrInvalidTLSConfig`: there is no "any
  certificate of the CA" mode.
- **FIPS:** key exchange is limited to P-256 and P-384. `crypto/tls` takes
  no TLS 1.3 cipher-suite setting, so both ends check the negotiated suite
  after the handshake and close a connection that is not
  `TLS_AES_128_GCM_SHA256` or `TLS_AES_256_GCM_SHA384`
  (`quicagent.ErrCipherSuite`), in every build.
- **No SSH fallback.** A target that runs the agent is reached only over
  QUIC; a failed connection is an error, never a retry over SSH.

`NewClient` and `NewServer` refuse a TLS configuration without the
certificate and CA pool their side needs (`ErrInvalidTLSConfig`). They
force the TLS version, ALPN and curves themselves, so a caller cannot
weaken them.

## Wire format

Each operation is one bidirectional QUIC stream:

1. the client writes a request frame,
2. for a copy, the client writes exactly `size` raw body bytes,
3. the client closes its send side,
4. the agent writes one response frame and closes the stream.

A frame is a 4-byte big-endian length followed by that many bytes of JSON,
at most 16 MiB.

| Operation | Request | Response |
|-----------|---------|----------|
| `run` | `command` | `stdout`, `stderr`, `exit_code` |
| `copy` | `path`, `size` + body | `size`, `sha256` |
| `stat` | `path` | `size`, `mtime` or `not_found` |

Any response may carry `error` instead; the agent then also stops reading
the stream.

- **Run** executes the command with `/bin/sh -c`, as an SSH session would.
  A non-zero exit gives `quicagent.ErrCommand` with the status and the
  output (stderr, else stdout). Stdout and stderr together may hold
  2 MiB, enforced while the command runs: the write that passes the budget
  kills the command's process group and the response carries
  `quicagent.ErrOutputTooLarge` instead of the output.
- **CopyFileStream** streams the file without buffering it. The client
  sends exactly the size it announced and hashes those same bytes: a file
  that grows during the upload is cut at that size, and one that shrinks
  fails with `quicagent.ErrSourceChanged` before the agent commits it. The agent
  writes a temporary file beside the target, sets mode 0644 and renames it
  into place, so a failed copy never leaves a partial file at the target.
  The client compares the agent's sha256 with its own and returns
  `quicagent.ErrDigestMismatch` when they differ. A missing local file
  gives `deployer.ErrFileRead`.
- **StatRemote** returns size and modification time (Unix seconds), or
  `deployer.ErrRemoteFileNotFound`, the same contract as `SSHClient`.

Operations before `Connect` return `quicagent.ErrNotConnected`.

## Configuration

The deployer picks the transport from `bootstrap.yaml`:

| Key | Meaning |
|-----|---------|
| `deployer.transport` | `ssh` or `quic`. Empty means `ssh`, except in a FIPS process, where it means `quic` (see FIPS below) |
| `deployer.agent_port` | The agent's UDP port. Empty means 7443 |
| `deployer.agent_cert`, `deployer.agent_key` | PEM client certificate and key the deployer presents; required with `quic` |
| `deployer.agent_ca` | PEM bundle the agent's certificate must chain to; required with `quic` |
| `deployer.agent_server_name` | The name the agent's certificate must carry. Empty means `deployer.host` |

Relative paths resolve against `bootstrap.yaml`'s directory, `~` against the
home directory. With `quic`, a missing `agent_cert`, `agent_key` or
`agent_ca` is `ErrMissingRequiredField` naming the key; any other transport
name is `ErrInvalidConfig` on `deployer.transport`. `user`, `ssh_key` and
`known_hosts_path` are the SSH transport's keys and are not used with
`quic`.

## Certificates

Each key is made on the machine that keeps it, and a CA the operator
already has signs the request. The agent adds no CA of its own.

1. On the deploy target, the agent's key and request:

   ```sh
   deploy-agent csr -key /etc/trusted-platform/deploy-agent/agent.key \
     -out agent.csr -name deploy.example.com
   ```

   The signed certificate goes to
   `/etc/trusted-platform/deploy-agent/agent.crt` and the CA bundle that
   signs deployer certificates to
   `/etc/trusted-platform/deploy-agent/deployer-ca.pem`, the paths the unit
   passes to `-cert`, `-key` and `-client-ca`.

2. On the operator's machine, the deployer's key and request; the name is
   the deployer identity the agent will be told to serve:

   ```sh
   deploy-agent csr -key ~/.config/trusted-platform/deployer.key \
     -out deployer.csr -name deployer.example.com
   ```

`csr` creates a P-256 key at mode 0600 when the key file is missing and
keeps an existing key, so a rerun never orphans an installed certificate. It
does not create directories: make the key's directory first.
`-name` is repeatable or comma-separated; the names are the request's DNS
SANs and the first is its CN.

Sign both requests with the platform CA once the platform runs
(`platformctl ca sign-csr`). Before the first node exists there is no
platform CA: sign them with the operator's own CA. Keep the requests' DNS
SANs in the certificates: the agent authorizes the deployer by them, and the
deployer checks the agent's against `agent_server_name`.

## Install

On the deploy target, from a build of this repository:

```sh
make install-deploy-agent            # DESTDIR=<dir> stages into <dir>
```

It installs the binary to `/usr/local/bin/deploy-agent`, the unit to
`/lib/systemd/system/deploy-agent.service` and this page to
`/usr/share/doc/trusted-platform/remote-deploy.md`. The unit reads
`/etc/trusted-platform/deploy-agent.env`; set there at least
`DEPLOY_AGENT_DEPLOYER` (the deployer names the agent serves, the
`-deployer` flag). Unset, the agent refuses to start rather than start
open. `DEPLOY_AGENT_LISTEN` overrides the listen address (`:7443`).

## FIPS

In a FIPS process (`crypto/fips140.Enabled()`, e.g. `GODEBUG=fips140=only`,
the mode `make test-fips` runs), the deployer deploys over QUIC:

- an empty `deployer.transport` means `quic`;
- `deployer.transport: ssh` is `ErrInvalidConfig` on `deployer.transport`;
- `DeployConfig.ApplyDefaults` applies the same rule.

Outside FIPS an empty `deployer.transport` means `ssh`. The suite check
above holds in every build.

## Out of scope

- Certificate renewal and revocation for the agent and the deployer.
- Installing the agent over the network. A signed package (deb, apk) is planned
  ([plan 4523](../plans/4523.md)).
