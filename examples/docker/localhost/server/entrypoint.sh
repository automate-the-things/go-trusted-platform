#!/bin/bash

# shellcheck source=build/docker/devcontainer/wait-for.sh
source /usr/local/lib/wait-for.sh

# swtpm_listening succeeds once swtpm accepts a connection on its TPM port.
swtpm_listening() {
    : < /dev/tcp/127.0.0.1/2321
}

# platformd_listening succeeds once platformd accepts a connection on its HTTPS
# port, which it opens only after the platform is initialized.
platformd_listening() {
    : < /dev/tcp/127.0.0.1/8443
}

# mark_initialized records the first start as done once platformd listens, so
# a failed one is initialized again.
mark_initialized() {
    wait_for 300 "platformd on 127.0.0.1:8443" platformd_listening &&
        touch /opt/trusted-platform/trusted-data/.initialized
}

# Start TPM simulator in background if enabled
if [ "${TPM_SIMULATOR}" = "true" ]; then
    echo "Starting TPM simulator..."
    mkdir -p /tmp/tpm
    swtpm socket --tpmstate dir=/tmp/tpm --tpm2 --ctrl type=tcp,port=2322 --server type=tcp,port=2321 --flags not-need-init &
    wait_for 10 "swtpm on 127.0.0.1:2321" swtpm_listening || exit 1
    export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
fi

# Check if platform is already initialized
if [ ! -f /opt/trusted-platform/trusted-data/.initialized ]; then
    echo "Initializing platform for the first time..."
    # Clean up any partial initialization
    rm -rf /opt/trusted-platform/trusted-data/platform/keystore/hmac-keys/platform.pin
    mark_initialized &
    # exec: platformd takes the place of this shell and gets the stop signal.
    exec /usr/local/bin/platformd --init --raw-so-pin "${PASSWORD:-test}" --raw-pin "${PASSWORD:-test}" serve
else
    echo "Platform already initialized, starting..."
    exec /usr/local/bin/platformd serve --enable-mtls
fi
