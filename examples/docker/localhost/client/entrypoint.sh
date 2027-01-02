#!/bin/bash

# shellcheck source=build/docker/devcontainer/wait-for.sh
source /usr/local/lib/wait-for.sh

# swtpm_listening succeeds once swtpm accepts a connection on its TPM port.
swtpm_listening() {
    : < /dev/tcp/127.0.0.1/2321
}

# platformd_ready is what platformd prints once the platform is initialized and
# its web services run.
platformd_ready="Platform daemon running with webservices."

# relay_output copies platformd's output, and records the first start as done
# when platformd says so: a failed one is initialized again.
relay_output() {
    local line
    while IFS= read -r line || [ -n "$line" ]; do
        printf '%s\n' "$line"
        if [[ "$line" == *"$platformd_ready"* ]]; then
            touch /opt/trusted-platform/trusted-data/.initialized
            exec cat
        fi
    done
}

# Start TPM simulator in background if enabled
if [ "${TPM_SIMULATOR}" = "true" ]; then
    echo "Starting TPM simulator..."
    mkdir -p /tmp/tpm
    swtpm socket --tpmstate dir=/tmp/tpm --tpm2 --ctrl type=tcp,port=2322 --server type=tcp,port=2321 --flags not-need-init &
    wait_for 10 "swtpm on 127.0.0.1:2321" swtpm_listening || exit 1
    export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
fi

# init_platform runs the first start, copies its output to /tmp/init.log and
# passes a stop signal on to platformd. It sets init_status to platformd's exit
# status, and init_stopped to true when a signal ended it.
init_platform() {
    local platformd_pid relay_pid
    init_stopped=false
    trap 'init_stopped=true' TERM INT
    rm -f /tmp/init.pipe
    mkfifo /tmp/init.pipe || exit 1
    # Held open here, so the reader ends also when platformd is stopped before
    # it has opened the pipe.
    exec 3<> /tmp/init.pipe
    # The reader gets the pipe already open: one that opens it itself waits for
    # ever when platformd has ended and 3 is closed before it does so.
    exec 4< /tmp/init.pipe
    { tee /tmp/init.log | relay_output; } <&4 3>&- 4<&- &
    relay_pid=$!
    exec 4<&-
    /usr/local/bin/platformd --init --raw-so-pin "${PASSWORD:-test}" --raw-pin "${PASSWORD:-test}" serve > /tmp/init.pipe 2>&1 3>&- &
    platformd_pid=$!
    # The signal is sent until platformd has ended: one that comes before the
    # child process has become platformd can be lost.
    while kill -0 "$platformd_pid" 2> /dev/null; do
        if [ "$init_stopped" = "true" ]; then
            kill -TERM "$platformd_pid" 2> /dev/null
        fi
        sleep 0.5
    done
    wait "$platformd_pid"
    init_status=$?
    trap - TERM INT
    exec 3>&-
    wait "$relay_pid"
}

# Check if platform is already initialized
if [ ! -f /opt/trusted-platform/trusted-data/.initialized ]; then
    echo "Initializing platform for the first time..."
    # Clean up any partial initialization
    rm -rf /opt/trusted-platform/trusted-data/platform/keystore/hmac-keys/platform.pin
    init_platform

    # With a successful enrollment the first start keeps serving until it is
    # stopped, and the container ends with it.
    if [ "$init_stopped" = "true" ] || [ "$init_status" -eq 0 ]; then
        exit "$init_status"
    fi

    # The one failure expected in Docker: the server cannot validate the
    # enrollment challenge.
    if ! grep -q "enrollment failed: authorization failed" /tmp/init.log; then
        echo "Platform initialization failed. Exiting." >&2
        exit "$init_status"
    fi
    touch /opt/trusted-platform/trusted-data/.initialized
    echo "NOTE: ACME enrollment failed. This is expected in Docker environment."
    echo "The client will run without TLS certificates."
    echo "In production, use proper DNS or a reverse proxy for ACME validation."
fi

# Run the webservice, without --init
echo "Starting webservice..."
exec /usr/local/bin/platformd serve --enable-mtls