# Trusted Platform Localhost Example

A server and a client on one machine: the server runs a CA and an ACME server, and the client enrolls with it over ACME.

> **This example does not run with the current code.** Its Makefile calls
> `platformd config gen` and `platformd webservice`, neither of which
> `platformd` has (its commands are `serve` and `version`), looks for `platformd` in the repository root
> although `make build` writes `bin/platformd`, and needs the target
> `build-public-html`, which the root Makefile does not have. `make all` stops
> with an error. To start a platform, follow the
> [Quick Start](../../../README.md#quick-start), or start from
> [`web-test.example.yaml`](../../../configs/platform/standalone/web-test.example.yaml)
> to use a software TPM.

The rest of this page describes what the Makefile sets up. Besides Go and Make, its targets use `curl`, `jq`, `openssl` and Firefox.

## Architecture

```
┌─────────────────┐         ┌─────────────────┐
│     Server      │         │     Client      │
│                 │         │                 │
│  - CA Service   │ <────── │  - ACME Client  │
│  - ACME Server  │  ACME   │  - TPM Keys     │
│  - DNS Server   │         │  - Web Service  │
│  - Web Service  │         │                 │
│                 │         │                 │
│  Port: 8443     │         │  Ports: 8081,   │
│                 │         │         9443    │
└─────────────────┘         └─────────────────┘
```

Both use the host name of the machine, as `<hostname>.local`. The client enrolls with the ACME challenge `enroll-8081`, where the number is `CLIENT_PORT`.

## Commands

| Command | Description |
|---------|-------------|
| `make help` | Show the targets |
| `make all` | Clean, build and set up the server and the client |
| `make run-server`, `make run-client` | Run each one in its own terminal, the server first |
| `make status`, `make logs` | Show status and logs |
| `make check-hosts` | Check the `/etc/hosts` entries |
| `make test-webauthn` | Test WebAuthn |
| `make firefox-setup`, `make firefox` | Prepare and start Firefox |
| `make stop-all`, `make clean` | Stop the services; remove the generated files |

## Configuration

Set these on the command line, for example `make CLIENT_PORT=8082 all`:

| Variable | Default | Description |
|----------|---------|-------------|
| `PASSWORD` | `test` | The Security Officer and user PIN |
| `SERVER_PORT` | `8443` | The HTTPS port where the client and `make status` look for the server. The Makefile does not write it to the server's own web configuration, so keep the default |
| `CLIENT_PORT` | `8081` | Client HTTP port |
| `CLIENT_TLS_PORT` | `9443` | Client HTTPS port |

All three ports must be free and different. `make setup` writes the `server/` and `client/` directories.
