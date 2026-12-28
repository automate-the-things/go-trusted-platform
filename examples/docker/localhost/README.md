# Docker Trusted Platform Example

A server and a client in containers, with certificates issued by the server's CA.

> **This example does not run with the current code.** Its Makefile calls
> `platformd config gen`, which `platformd` does not have (its commands
> are `serve` and `version`), looks for `platformd` in the repository root
> although `make build` writes `bin/platformd`, and needs the target
> `build-public-html`, which the root Makefile does not have. `make all` stops
> with an error. To start a platform, follow the
> [Quick Start](../../../README.md#quick-start), or start from
> [`web-test.example.yaml`](../../../configs/platform/standalone/web-test.example.yaml)
> to use a software TPM.
>
> `make up` alone does not work either: the images copy files that `make all`
> would have generated.

The rest of this page describes what the Makefile and `docker-compose.yml` set up.

## Requirements

- Docker and Docker Compose V2
- Make
- Go
- `curl` and `jq`, for `make status`
- Firefox, `certutil` and `openssl`, for `make firefox`

## Services

**Server** (`platform.local:8443`)
- Certificate Authority (root and intermediate)
- ACME server
- DNS server
- Web services with TLS

**Client** (`edge-001.platform.local:9443`)
- ACME client. Its entrypoint treats a failed enrollment as expected in Docker
- Web services with TLS

`docker-compose.yml` publishes these ports on the host:

| Container | Port | Use |
|-----------|------|-----|
| Server | `8443` | HTTPS |
| Server | `8080` | HTTP |
| Server | `8053` | Public DNS, TCP only |
| Server | `9053` | Internal DNS, TCP only. The Makefile configures `8054` instead (`SERVER_DNS_INTERNAL`), so nothing answers on this port |
| Client | `9443` | HTTPS |
| Client | `8081` | HTTP |

## Commands

| Command | Description |
|---------|-------------|
| `make help` | Show the targets |
| `make all` | Build everything |
| `make up`, `make down` | Start and stop the containers |
| `make status`, `make logs` | Show service status and container logs |
| `make shell-server`, `make shell-client` | Open a shell in a container |
| `make firefox` | Trust the CA certificates and start Firefox; edits `/etc/hosts` with `sudo` |
| `make clean` | Remove the generated files; edits `/etc/hosts` with `sudo` |
