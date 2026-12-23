#!/bin/bash
# ABOUTME: Unsticks the ZQ2 JSON-RPC port when its 100-connection limit is held by long-lived WebSockets (every request gets 429).
# ABOUTME: Run every minute by zq2-rpc-unstick.timer; closes all established sockets on the port only after repeated 429s.
set -euo pipefail

readonly RPC_PORT="${RPC_PORT:-4201}"
readonly RPC_URL="${RPC_URL:-http://127.0.0.1:${RPC_PORT}}"
readonly PROBES="${PROBES:-3}"
readonly PROBE_INTERVAL="${PROBE_INTERVAL:-5}"
readonly SS_BIN="${SS_BIN:-/usr/bin/ss}"
readonly BODY='{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'

log() { echo "zq2-rpc-unstick: ${*}"; }

probe() {
    curl -s -o /dev/null -m 10 -w '%{http_code}' \
        -H 'content-type: application/json' -d "${BODY}" "${RPC_URL}" || true
}

main() {
    local code
    local i
    # Any answer other than 429 (200, or 000 while the node restarts) means there is nothing to unstick.
    for (( i = 1; i <= PROBES; i++ )); do
        code=$(probe)
        [[ "${code}" == "429" ]] || exit 0
        (( i < PROBES )) && sleep "${PROBE_INTERVAL}"
    done

    local -r filter="( sport = :${RPC_PORT} )"
    local before
    before=$("${SS_BIN}" -Htn state established "${filter}" | wc -l)
    "${SS_BIN}" -K state established "${filter}" > /dev/null
    log "port ${RPC_PORT} answered 429 ${PROBES} times; closed ${before} established sockets; now answers $(probe)"
}

main
