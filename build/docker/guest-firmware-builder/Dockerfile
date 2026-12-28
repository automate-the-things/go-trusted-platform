# Builds the guest firmware of a confidential node (docs/confidential-node/)
# from pinned edk2 sources and the platform description in platform/. README.md
# says why no distribution firmware serves.
#
# alpine-first per the company devops convention.
FROM alpine:3.22

RUN apk add --no-cache \
    bash \
    build-base \
    coreutils \
    findutils \
    iasl \
    nasm \
    python3 \
    tar \
    util-linux-dev \
    util-linux-misc \
    wget

WORKDIR /build

COPY build-guest-firmware.sh /build/
RUN chmod +x /build/build-guest-firmware.sh

# Baked in, not bind-mounted: a bind mount is resolved by the Docker daemon on
# ITS filesystem, which inside a CI job container is not the checkout. The files
# are cache-key inputs, so the image is rebuilt when they change.
COPY platform /platform

ENTRYPOINT ["/build/build-guest-firmware.sh"]
