# Web Server — CLI

> **Status: NORMATIVE** · Scope: web-related CLI surface · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The console that this server can serve is built in its own repository, trusted-platform-console.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. There is no `platformctl web` command group

**This feature has no command group of its own, and that is deliberate.** The
web server is configured through the `webservices:` section of the platform
configuration file and started by `platformd` when that section exists; the
console is a static bundle, not something a CLI verb manages. There is nothing
to add, get, list or delete at runtime.

`pkg/cli/commands/` has no `web`, `webserver` or `webservice` package, and
`platformctl` registers no such subcommand.

The feature has three touchpoints: `platformctl iso create --webui` (§2),
`platformd serve` (§3) and the make targets (§4).

---

## 2. `platformctl iso create --webui`

The one flag of `iso create` that is about this feature. It selects the
console bundle that goes on the installer ISO.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--webui` | string | `""` | Path to a WebUI directory or tarball — `public_html` or `public_html.tar.gz` |

**Resolution order** (`resolveWebUIPath`, `pkg/cli/commands/iso/iso_builder.go`):

1. The `--webui` path. If it does not exist, the build stops with
   `specified WebUI path not found: <path>`.
2. `public_html.tar.gz` in the current directory.
3. `public_html/` in the current directory, when it is not empty.
4. `make build-public-html`. The Makefile has no such target, so this step
   always fails and the build stops with `failed to auto-build WebUI`.

An ISO build therefore needs a console from one of the first three. Build it in
the trusted-platform-console repository.

```bash
# Explicit bundle
platformctl iso create --config iso.yaml --webui ./public_html.tar.gz

# public_html.tar.gz or public_html/ in the current directory
platformctl iso create --config iso.yaml
```

The installer copies the bundle to `/var/lib/trusted-platform/public_html`,
mode 755 for directories and 644 for files, owned by root. Point
`webservices[].home` at that path.

Global `platformctl` flags (`--config`, `--context`, `--transport`,
`--server`, `--server-name`, `--output`, `--verbose`, `--no-color`) apply as
everywhere else; `iso create` is a **local** command and does not contact a
daemon.

---

## 3. `platformd` — how the server starts

`platformd serve` starts the web services automatically when a `webservices:`
(or singular `webservice:`) section is present in the configuration. **There is
no `--web`, `--http-port`, `--tls-port` or `--home` flag** — the listener
addresses, the static root, TLS identity, CORS, virtual hosts and JWT settings
are all configuration
([engineering.md](engineering.md) §6, [`docs/daemon/cli.md`](../daemon/cli.md) §7.1).

Consequences worth stating:

- **To change a port, edit the config and restart.** There is no override.
- **A binary built with `WITH_WEBUI=1` ignores the top-level `home`** and serves the
  embedded bundle. There is no runtime flag to prefer the disk copy; that is a
  build-time decision.

---

## 4. Build and test targets

Not CLI verbs. Full detail in [engineering.md](engineering.md) §8 and §9.

```bash
make test-webui                   # test the build with the console, on a copy of the tree
make build WITH_WEBUI=1           # embed the console copied into pkg/webserver/embed/dist
make build-no-web                 # build without the console
make swagger                      # write the OpenAPI document to public_html/swagger
make swagger-ui                   # add the Swagger UI files
make webservice                   # build platformd and run it with mTLS enabled
make webservice-verify-tls DOMAIN=example.com   # openssl s_client against localhost:8443
make test-webservice              # JWT signing-method tests
make integration-test-webservice  # pkg/webservice/v1/test in a privileged container
make coverage-webservice          # tests and coverage report of pkg/webservice
```

`WITH_WEBUI` defaults to `0`. The targets that build and test the console itself
are in the trusted-platform-console repository.

---

## 5. Parity

This feature has no verbs, so it adds nothing to the integration parity suite.
The flag `iso create --webui` belongs to the ISO command group;
`pkg/cli/commands/iso/create_test.go` asserts that it is registered.

---

## 6. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/cli.md`](../daemon/cli.md) — `platformd`, the daemon that hosts this server (§7.1), plus the global flags and the `platformctl` command tree
