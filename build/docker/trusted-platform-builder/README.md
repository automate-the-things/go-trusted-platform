# trusted-platform-builder

This is the build environment for the Trusted Platform software. The image contains the Go toolchain, the build dependencies and a copy of the source tree. Building the image compiles nothing.

There are two variants: `Dockerfile-debian` (glibc) and `Dockerfile-alpine` (musl).

# Build

Run the following command from the repository root, which is the build context. The source is copied to `go-trusted-platform` under the `BUILD_DIR` build argument, which defaults to `/builder`.

    docker build --load -t trusted-platform-builder -f build/docker/trusted-platform-builder/Dockerfile-debian .

`make docker-builder-load` builds both variants for amd64 and arm64.
