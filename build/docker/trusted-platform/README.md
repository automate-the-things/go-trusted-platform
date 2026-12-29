# trusted-platform

This is the runtime container for the Trusted Platform software. The image runs
`/usr/local/bin/platformd` as its entry point, as user 1000, and has empty
`etc`, `log` and `data` directories under `/trusted-platform`.

# Build

The included `Makefile` builds the platform runtime images from
`Dockerfile-debian` and `Dockerfile-alpine`; no target here builds the `-debug`
and `-swtpm` Dockerfiles beside them. Run `make build` and `make build-arm64` in
the repository root first: the images carry those binaries. The images ship no
configuration: start from a deployment profile in [`configs/platform/templates/`](../../../configs/platform/templates/README.md).

# Makefile

### Variables

| Variable Name | Description                                              | Default Value      |
|---------------|----------------------------------------------------------|--------------------|
| `APPNAME`     | Image name prefix.                                       | `trusted-platform` |
| `PLATFORMD`   | Name prefix of the per-architecture binary copies.       | `platformd`        |
| `BINARY_AMD64` | Host-built amd64 `platformd` the images carry.          | `../../../bin/platformd` |
| `BINARY_ARM64` | Host-built arm64 `platformd` the images carry.          | `../../../bin/aarch64/platformd` |
| `VOLUME`      | Host directory created for the runtime `etc/log/data`.   | `./trusted-data`   |
| `APT_PROXY`   | URL of an apt cache that `build-debian` downloads packages through. It reaches the build as a BuildKit secret, so the image does not record it. | empty: `apt-get` downloads directly |

### Targets

| Target Name    | Description                                                              |
|----------------|--------------------------------------------------------------------------|
| `default`      | `clean`, `volume`, `binaries`, `build-debian` and `build-alpine`.         |
| `volume`       | Creates `$(VOLUME)/etc`, `log` and `data`.                               |
| `binaries`     | Copies the host-built static binaries (root `make build` and `make build-arm64`) to `platformd-amd64` and `platformd-arm64`. |
| `build-debian` | Builds the Debian runtime image from `Dockerfile-debian` for amd64 and arm64 and loads it as `$(APPNAME)-debian:amd64` and `$(APPNAME)-debian:arm64`. |
| `build-alpine` | Builds the Alpine runtime image from `Dockerfile-alpine` for amd64 and arm64 and loads it as `$(APPNAME)-alpine:amd64` and `$(APPNAME)-alpine:arm64`. |
| `clean`        | Removes the volume and the copied binaries.                              |
