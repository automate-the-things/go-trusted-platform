# Trusted Platform Internal DNS Example

A server and a client that find each other by internal DNS names only, with no public domain.

> **This example does not run with the current code.** Its Makefile calls
> `platformd config gen` and `platformd webservice`, neither of which
> `platformd` has (its commands are `serve` and `version`), looks for `platformd` in the repository root
> although `make build` writes `bin/platformd`, and needs the target
> `build-public-html`, which the root Makefile does not have. `make all` stops
> with an error. To start a platform, follow the
> [Quick Start](../../../README.md#quick-start), or start from
> [`web-test.example.yaml`](../../../configs/platform/standalone/web-test.example.yaml)
> to use a software TPM. That file has no `dns` section, so it starts no DNS server.

The rest of this page describes what the Makefile sets up.

## Names and Ports

| Setting | Make variable | Default |
|---------|---------------|---------|
| Internal domain | `INTERNAL_DOMAIN` | `internal` |
| Server | `SERVER_HOSTNAME`, `SERVER_PORT` | `server.internal:8443` |
| Client | `CLIENT_HOSTNAME`, `CLIENT_TLS_PORT` | `client-001.internal:9443` |
| Client HTTP port | `CLIENT_PORT` | `8081` |
| Public DNS port on the server | `DNS_PUBLIC_PORT` | `8053` |
| Internal DNS port on the server, for `.internal` names | `DNS_INTERNAL_PORT` | `8054` |

The two DNS ports must be different.

## Resolving the Names

Use one of these on each machine:

- Forward port 53 to the internal DNS port:

  ```bash
  sudo socat UDP4-LISTEN:53,fork,reuseaddr UDP4:<server-ip>:8054
  ```

- Add the names to `/etc/hosts`:

  ```
  <server-ip>  server.internal
  <client-ip>  client-001.internal
  ```

`make dns-forward` prints the forwarding options. [DNS Forwarding Setup](dns-forwarding.md)
describes more of them, and [Running DNS on Port 53 Without Root](dns-port-53.md) describes
how to do without a forwarder.

## Commands

| Command | Description |
|---------|-------------|
| `make help` | Show the targets and the settings in use |
| `make all` | Clean, build and set up the server and the client |
| `make run-server`, `make run-client` | Run each one in its own terminal |
| `make status`, `make logs` | Show status and logs |
| `make test-dns` | Test DNS resolution |
| `make setcap` | Allow `platformd` to bind port 53 without root |
| `make firefox` | Open the client in Firefox |
| `make stop-all`, `make clean` | Stop the services; remove the generated files |
