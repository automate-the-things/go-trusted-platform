#!/bin/bash
# Build the guest firmware of a confidential node from pinned edk2 sources and
# the platform description beside this script. Runs inside the
# guest-firmware-builder container; see the Makefile for the host side.
#
# Inputs (environment):
#   EDK2_COMMIT, EDK2_SHA256        tianocore/edk2 commit and the sha256 of its
#                                   archive (fail-closed)
#   OPENSSL_COMMIT, OPENSSL_SHA256  the submodules that commit names and this
#   BROTLI_COMMIT, BROTLI_SHA256    platform compiles, pinned the same way
#   GUEST_FIRMWARE_CACHE_KEY        the key the caller derived from every build
#                                   input, recorded in the manifest
# Directories:
#   /platform   the platform description, baked into the image
#   /output     GUEST_SEV.fd, SHA256SUMS, manifest.json
#   /build/src  source archive cache, a named docker volume
#   /build/work scratch tree; its path is in the debug records of the firmware,
#               so two builds are the same file only if both use the same one
# Test overrides (the container uses the defaults above):
# GUEST_FIRMWARE_OUT_DIR, _PLATFORM_DIR, _SRC_DIR and _WORK_DIR.
set -euo pipefail

: "${EDK2_COMMIT:?EDK2_COMMIT is required}"
: "${EDK2_SHA256:?EDK2_SHA256 is required}"
: "${OPENSSL_COMMIT:?OPENSSL_COMMIT is required}"
: "${OPENSSL_SHA256:?OPENSSL_SHA256 is required}"
: "${BROTLI_COMMIT:?BROTLI_COMMIT is required}"
: "${BROTLI_SHA256:?BROTLI_SHA256 is required}"
: "${GUEST_FIRMWARE_CACHE_KEY:?GUEST_FIRMWARE_CACHE_KEY is required}"
OUT="${GUEST_FIRMWARE_OUT_DIR:-/output}"
PLATFORM="${GUEST_FIRMWARE_PLATFORM_DIR:-/platform}"
SRC="${GUEST_FIRMWARE_SRC_DIR:-/build/src}"
WORK="${GUEST_FIRMWARE_WORK_DIR:-/build/work}"

for f in GuestSev.dsc GuestSev.fdf UkiLoadImageLib/UkiLoadImageLib.inf UkiLoadImageLib/UkiLoadImageLib.c; do
    [ -r "$PLATFORM/$f" ] || { echo "missing builder input $PLATFORM/$f" >&2; exit 2; }
done

mkdir -p "$SRC" "$OUT"

# unpack REPO COMMIT SHA256 DEST: the archive of a commit, checked against its
# pin before a byte of it is unpacked. A cached archive is checked the same way.
unpack() {
    local archive="$SRC/${1//\//-}-$2.tar.gz"
    if [ ! -f "$archive" ]; then
        echo "downloading $1 at $2"
        rm -f "$archive.part"
        wget -q --connect-timeout=20 --read-timeout=60 --tries=3 --waitretry=5 \
            --retry-connrefused --max-redirect=10 \
            -O "$archive.part" "https://codeload.github.com/$1/tar.gz/$2"
        mv "$archive.part" "$archive"
    fi
    if ! echo "$3  $archive" | sha256sum -c - >/dev/null 2>&1; then
        rm -f "$archive"
        echo "error: the archive of $1 at $2 does not have the pinned sha256 $3" >&2
        exit 1
    fi
    echo "verified $1 at $2"
    mkdir -p "$4"
    tar -C "$4" --strip-components=1 -xzf "$archive"
}

rm -rf "$WORK"
mkdir -p "$WORK"
unpack tianocore/edk2 "$EDK2_COMMIT" "$EDK2_SHA256" "$WORK/edk2"
unpack openssl/openssl "$OPENSSL_COMMIT" "$OPENSSL_SHA256" "$WORK/edk2/CryptoPkg/Library/OpensslLib/openssl"
unpack google/brotli "$BROTLI_COMMIT" "$BROTLI_SHA256" "$WORK/edk2/BaseTools/Source/C/BrotliCompress/brotli"
cp -r "$WORK/edk2/BaseTools/Source/C/BrotliCompress/brotli/." \
    "$WORK/edk2/MdeModulePkg/Library/BrotliCustomDecompressLib/brotli"

cd "$WORK/edk2"
# The build refuses a package whose declared include directory is missing. These
# belong to submodules no module of this platform compiles.
mkdir -p \
    CryptoPkg/Library/MbedTlsLib/mbedtls/include/mbedtls \
    CryptoPkg/Library/MbedTlsLib/mbedtls/library \
    MdePkg/Library/BaseFdtLib/libfdt/libfdt \
    MdePkg/Library/MipiSysTLib/mipisyst/library/include \
    SecurityPkg/DeviceSecurity/SpdmLib/libspdm/include
cp -r "$PLATFORM" GuestSev

# No value of the build may come from the clock or from the caller's locale.
export SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C PYTHONHASHSEED=0
make -C BaseTools -j"$(nproc)" >"$WORK/basetools.log" 2>&1 \
    || { tail -n 40 "$WORK/basetools.log" >&2; echo "error: the edk2 build tools did not build" >&2; exit 1; }

export WORKSPACE="$PWD" PACKAGES_PATH="$PWD" PYTHON_COMMAND=python3
# edksetup.sh reads its own positional parameters and unset variables.
set +u
# shellcheck disable=SC1091
. ./edksetup.sh BaseTools >/dev/null
set -u

# DEBUG, not RELEASE: a failed assertion must stop the machine. RELEASE compiles
# the assertions out. The messages go to QEMU's debug console, which a host has
# to ask for, and hold no secret.
build -q -a X64 -b DEBUG -t GCC -n "$(nproc)" -p GuestSev/GuestSev.dsc

fd=Build/GuestSev/DEBUG_GCC/FV/GUEST_SEV.fd
[ -s "$fd" ] || { echo "error: the build left no $fd" >&2; exit 1; }
rm -f "$OUT/GUEST_SEV.fd" "$OUT/SHA256SUMS" "$OUT/manifest.json"
cp "$fd" "$OUT/GUEST_SEV.fd"
(cd "$OUT" && sha256sum GUEST_SEV.fd >SHA256SUMS)
# The manifest is written last: a build that stopped half-way has none, and the
# next run builds again.
cat >"$OUT/manifest.json" <<EOF
{
  "cache_key": "$GUEST_FIRMWARE_CACHE_KEY",
  "edk2_commit": "$EDK2_COMMIT",
  "edk2_sha256": "$EDK2_SHA256",
  "openssl_commit": "$OPENSSL_COMMIT",
  "brotli_commit": "$BROTLI_COMMIT",
  "sha256": "$(cut -d' ' -f1 "$OUT/SHA256SUMS")"
}
EOF
echo "built $OUT/GUEST_SEV.fd"
