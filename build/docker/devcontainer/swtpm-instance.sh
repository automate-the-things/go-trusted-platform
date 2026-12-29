# shellcheck shell=bash
#
# swtpm-instance.sh: the devcontainer's own software TPM (`entrypoint.sh
# swtpm-start` / `swtpm-stop`), scoped to one state directory (#3108).
#
# The instance is the `swtpm socket` process whose --tpmstate names
# SWTPM_DIR. Starting reuses a healthy instance, and a restart keeps the
# provisioned state, so the TPM's EK and every key sealed to it survive a
# second start. Stopping signals that instance only: a QEMU guest's emulator
# on another state directory is never touched.
#
# Sourced by entrypoint.sh after swtpm-provision.sh and wait-for.sh.

# SWTPM_DIR is the state directory; the server socket is swtpm.sock in it.
SWTPM_DIR="${SWTPM_DIR:-/tmp/swtpm}"
# SWTPM_PIDFILE records the instance's pid for other tools to read.
SWTPM_PIDFILE="${SWTPM_PIDFILE:-/run/swtpm.pid}"

# swtpm_instance_pids prints the pid of every `swtpm socket` process whose
# --tpmstate is dir=$SWTPM_DIR, one per line.
swtpm_instance_pids() {
    local cmdline pid arg
    local -a args
    for cmdline in /proc/[0-9]*/cmdline; do
        pid="${cmdline#/proc/}"
        pid="${pid%/cmdline}"
        mapfile -d '' -t args < "$cmdline" 2> /dev/null || continue
        [ "${#args[@]}" -ge 2 ] || continue
        [ "${args[0]##*/}" = swtpm ] && [ "${args[1]}" = socket ] || continue
        for arg in "${args[@]:2}"; do
            if [ "$arg" = "dir=${SWTPM_DIR}" ]; then
                echo "$pid"
                break
            fi
        done
    done
}

# swtpm_provisioned succeeds when SWTPM_DIR holds a TPM 2.0 state
# swtpm_setup created (its permanent-state file).
swtpm_provisioned() {
    [ -s "${SWTPM_DIR}/tpm2-00.permall" ]
}

# stop_swtpm_instance signals the SWTPM_DIR instance (TERM, then KILL past a
# 5 s deadline) and removes its pid file and sockets. The state stays.
stop_swtpm_instance() {
    local pid
    for pid in $(swtpm_instance_pids); do
        kill -TERM "$pid" 2> /dev/null || true
        if ! wait_for 5 "swtpm ${pid} to exit" process_gone "$pid"; then
            kill -KILL "$pid" 2> /dev/null || true
            wait_for 5 "swtpm ${pid} to exit" process_gone "$pid" || return 1
        fi
    done
    rm -f "$SWTPM_PIDFILE" "${SWTPM_DIR}/swtpm.sock" "${SWTPM_DIR}/swtpm.sock.ctrl"
}

start_swtpm() {
    echo "=== Starting Software TPM (swtpm) ==="
    local sock="${SWTPM_DIR}/swtpm.sock"
    local pids pid

    pids=$(swtpm_instance_pids)
    if [ -n "$pids" ] && [ "$(wc -l <<< "$pids")" -eq 1 ] && [ -S "$sock" ]; then
        echo "$pids" > "$SWTPM_PIDFILE"
        echo "swtpm already running on ${sock} (PID: ${pids})"
        echo "=== Software TPM Started ==="
        return 0
    fi
    # An instance without its socket (or two on one state) is not healthy.
    stop_swtpm_instance || return 1

    mkdir -p "$SWTPM_DIR"
    if swtpm_provisioned; then
        echo "Reusing the provisioned swtpm state in ${SWTPM_DIR}"
    else
        # Provision it like shipped hardware, with an EK and an EK certificate
        echo "Initializing swtpm state..."
        if ! provision_swtpm_state "$SWTPM_DIR"; then
            echo "ERROR: the swtpm has no EK and EK certificate"
            return 1
        fi
    fi

    echo "Starting swtpm daemon..."
    swtpm socket --tpm2 \
        --tpmstate "dir=${SWTPM_DIR}" \
        --server "type=unixio,path=${sock}" \
        --ctrl "type=unixio,path=${sock}.ctrl" \
        --flags startup-clear,not-need-init \
        --log "level=1,file=${SWTPM_DIR}/swtpm.log" \
        < /dev/null >> "${SWTPM_DIR}/swtpm.log" 2>&1 &
    pid=$!
    echo "$pid" > "$SWTPM_PIDFILE"

    if wait_for 10 "swtpm socket ${sock}" test -S "$sock"; then
        echo "swtpm started successfully (PID: ${pid})"
        echo "=== Software TPM Started ==="
        return 0
    fi
    echo "ERROR: swtpm socket not found"
    return 1
}

stop_swtpm() {
    echo "=== Stopping Software TPM ==="
    stop_swtpm_instance
    echo "=== Software TPM Stopped ==="
}
