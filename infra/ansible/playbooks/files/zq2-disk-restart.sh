#!/bin/bash
# ABOUTME: Restarts the ZQ2 node before a RocksDB TTL compaction fills /data; the stop makes RocksDB drop its partial output.
# ABOUTME: Run every minute by zq2-disk-restart.timer; settings in /etc/default/zq2-disk-restart. Every "skip" is retried a minute later.
set -euo pipefail

readonly DATA_DIR="${DATA_DIR:-/data}"
readonly MIN_FREE_GB="${MIN_FREE_GB:-60}"
readonly MIN_INTERVAL="${MIN_INTERVAL:-3600}"
# /health of the node that must carry the traffic meanwhile; "none" for a node outside the load balancer.
readonly PEER_HEALTH_URL="${PEER_HEALTH_URL:?set it to a URL or to none}"
readonly PEER_PROBES="${PEER_PROBES:-3}"
readonly PEER_PROBE_INTERVAL="${PEER_PROBE_INTERVAL:-10}"
readonly STAMP="${STAMP:-/var/lib/zq2-disk-restart/last-restart}"
# Exists from the stop until the node runs again, so that a later run can finish an interrupted restart.
readonly UNFINISHED="${UNFINISHED:-/var/lib/zq2-disk-restart/unfinished}"
readonly START_RETRY_DELAY="${START_RETRY_DELAY:-10}"

log() { echo "zq2-disk-restart: ${*}"; }

free_gb() { df -BG --output=avail "${DATA_DIR}" | tail -n 1 | tr -dc '0-9'; }

containers() { docker ps --filter 'name=^zilliqa-' --format '{{.Names}}'; }

peer_healthy() {
    [[ "${PEER_HEALTH_URL}" == "none" ]] && return 0
    local i
    local code
    for (( i = 1; i <= PEER_PROBES; i++ )); do
        code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "${PEER_HEALTH_URL}" || true)
        if [[ "${code}" != "200" ]]; then
            log "skip: peer answered ${code} (check ${i}/${PEER_PROBES}), next try in a minute"
            return 1
        fi
        (( i == PEER_PROBES )) || sleep "${PEER_PROBE_INTERVAL}"
    done
}

start_node() {
    local i
    for (( i = 1; i <= 3; i++ )); do
        # The unit stays active after its container is gone, and then a start alone does nothing.
        systemctl stop zilliqa || log "systemctl stop failed, starting anyway"
        if systemctl start zilliqa && [[ -n "$(containers)" ]]; then
            rm -f "${UNFINISHED}"
            log "node started: $(free_gb) GB free"
            return 0
        fi
        log "ERROR: start ${i}/3 failed"
        sleep "${START_RETRY_DELAY}"
    done
    log "ERROR: the node is down, next try in a minute"
    return 1
}

restart_node() {
    local -r name="${1}"
    # Not "systemctl stop" first: it gives up after 90 s while the container can need up to 600 s.
    docker stop -t 600 --signal SIGTERM "${name}" > /dev/null || log "docker stop failed"
    if [[ -n "$(containers)" ]]; then
        log "ERROR: ${name} is still running, not starting a second one"
        return 1
    fi
    start_node
}

main() {
    local free name last=0 now
    name=$(containers)
    # Older than an hour: someone may have stopped the node on purpose since then.
    if [[ -z "${name}" && -n "$(find "${UNFINISHED}" -mmin -60 2> /dev/null)" ]]; then
        log "finishing an interrupted restart"
        start_node
        return
    fi

    free=$(free_gb)
    (( free <= MIN_FREE_GB )) || exit 0

    if [[ -z "${name}" ]]; then
        log "skip: ${free} GB free but no zilliqa container is running"
        exit 0
    fi
    [[ ! -s "${STAMP}" ]] || last=$(< "${STAMP}")
    now=$(date +%s)
    if (( now - last < MIN_INTERVAL )); then
        log "skip: ${free} GB free but restarted $(( (now - last) / 60 )) min ago"
        exit 0
    fi
    peer_healthy || exit 0

    log "${free} GB free: restarting ${name}"
    # Written only here, so a skip never starts the minimum interval.
    mkdir -p "$(dirname "${STAMP}")"
    echo "${now}" > "${STAMP}"
    touch "${UNFINISHED}"
    restart_node "${name}"
}

main
