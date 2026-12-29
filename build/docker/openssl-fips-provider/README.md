# OpenSSL FIPS Provider Builder

This Docker container builds the OpenSSL FIPS provider module (`fips.so`) for the system OpenSSL of a host installed in FIPS mode. The builder is for x86_64 only.

## Why Pre-Build?

Instead of building OpenSSL from source during installation (which is slow and resource-intensive), we pre-build ONLY the FIPS provider module in this Docker container and include it in the ISO. This approach:

- **Faster installation**: No compilation needed during installation
- **Smaller resource requirements**: Installation VM doesn't need build tools or 4GB+ RAM
- **Fixed source version**: Every build uses the same OpenSSL release

## Architecture

1. **Pre-build FIPS module** in Docker (this container)
2. **Include in ISO** during ISO creation
3. **Copy to system** during installation to `/usr/lib/ossl-modules/fips.so`
4. **Use Alpine's system OpenSSL** package (not custom-built OpenSSL)

## Build Configuration

The FIPS provider is built with:

- OpenSSL 3.1.2, the default of `OPENSSL_FIPS_VERSION` in `build-fips-provider.sh`. The Makefile passes `OPENSSL_VERSION` (3.4.1), which the script does not read, so `make build OPENSSL_VERSION=...` changes nothing
- `--prefix=/usr` (NOT `/usr/local`)
- `--libdir=lib` (NOT `lib64`)
- `--openssldir=/etc/ssl`
- `enable-fips`
- Security hardening: `no-ssl3`, `no-weak-ssl-ciphers`, `OPENSSL_TLS_SECURITY_LEVEL=2`

## Usage

Build the FIPS provider module:

```bash
make build
```

This will:
1. Build the Docker image
2. Run the container to build the FIPS provider
3. Create the SHA256 checksum
4. Copy the results to `output/`

Remove `output/` and the builder image:

```bash
make clean
```

`make test` looks for `output/fips.so`, but the build writes the module to `output/usr/lib/ossl-modules/fips.so`, so the target reports that the module is missing. Check the module this way instead:

```bash
cd output && sha256sum -c fips.so.sha256
```

## Output

After building, you'll find in `output/`:

- `usr/lib/ossl-modules/fips.so` - The FIPS provider module
- `fips.so.sha256` - SHA256 checksum
- `openssl-fips-version.txt` - OpenSSL version used
- `README.txt` - Notes on how to install the module by hand

## Integration

Only a FIPS ISO (`platformctl iso create --fips`) uses this builder. The ISO build does not read `output/`: it runs the `openssl-fips-provider-builder` image again, so build the image first, and copies its result to `fips-artifacts/` on the ISO (`CopyFIPSArtifacts` in `pkg/iso/customize.go`). The Alpine installation copies `fips.so` from there (`pkg/installer/alpine/fips.go`).
