#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — measure one command's exchange deadline from a readiness event
# Sourced by the dependency-unblock ceremony. Not an entry point.

# Readiness is the first established TCP connection to the hub named by a
# ws:// or wss:// URI, or the first open of a database file for a command that
# does not use a hub. The exchange deadline starts at that event. A command
# that exits earlier returns at once and is not started again.

uri_port() {
    local uri="$1"
    local scheme="${uri%%://*}"
    local rest="${uri#*://}"
    local port
    rest="${rest%%/*}"
    rest="${rest##*@}"
    port="${rest##*:}"
    if [[ ! "$port" =~ ^[0-9]+$ ]]; then
        case "$scheme" in
            wss) port=443 ;;
            ws) port=80 ;;
            *) return 1 ;;
        esac
    fi
    printf '%s' "$port"
}

hub_uri_from_arguments() {
    local previous="" argument found=""
    for argument in "$@"; do
        if [[ "$argument" == --uri=* ]]; then
            found="${argument#--uri=}"
        elif [[ "$previous" == "--uri" ]]; then
            found="$argument"
        fi
        previous="$argument"
    done
    printf '%s' "$found"
}

_tcp_inodes_for_port() {
    local port="$1"
    local hex
    local -a files=(/proc/net/tcp)
    printf -v hex '%04X' "$port"
    [[ -r /proc/net/tcp6 ]] && files+=(/proc/net/tcp6)
    awk -v port="$hex" 'NR > 1 {
        n = split($3, remote, ":")
        if (n >= 2 && toupper(remote[2]) == port && $4 == "01") print $10
    }' "${files[@]}"
}

_pid_has_socket() {
    local pid="$1"
    local known="$2"
    local fd link inode listed
    [[ -d /proc/"$pid"/fd ]] || return 1
    for fd in /proc/"$pid"/fd/*; do
        link=$(readlink "$fd" 2>/dev/null || true)
        case "$link" in
            socket:\[*[0-9]\])
                inode=${link#socket:[}
                inode=${inode%]}
                while IFS= read -r listed; do
                    [[ "$listed" == "$inode" ]] && return 0
                done <<EOF
$known
EOF
                ;;
        esac
    done
    return 1
}

_pid_has_file() {
    local pid="$1"
    local path="$2"
    local fd target
    [[ -d /proc/"$pid"/fd ]] || return 1
    for fd in /proc/"$pid"/fd/*; do
        target=$(readlink "$fd" 2>/dev/null || true)
        [[ "$target" == "$path" ]] && return 0
    done
    return 1
}

_visit_pids() {
    # One level of children only. The Core CLI connects in this process.
    local pid="$1"
    local children child
    printf '%s\n' "$pid"
    children=$(cat /proc/"$pid"/task/"$pid"/children 2>/dev/null || true)
    for child in $children; do
        printf '%s\n' "$child"
    done
}

hub_is_connected() {
    local pid="$1"
    local uri="$2"
    local port known candidate
    port=$(uri_port "$uri") || return 1
    known=$(_tcp_inodes_for_port "$port")
    [[ -n "$known" ]] || return 1
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] || continue
        _pid_has_socket "$candidate" "$known" && return 0
    done <<EOF
$(_visit_pids "$pid")
EOF
    return 1
}

file_is_open() {
    local pid="$1"
    local path="$2"
    local candidate canonical
    [[ -e "$path" && ! -L "$path" ]] || return 1
    canonical=$(readlink -f -- "$path")
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] || continue
        _pid_has_file "$candidate" "$canonical" && return 0
    done <<EOF
$(_visit_pids "$pid")
EOF
    return 1
}

bounded_is_ready() {
    local pid="$1"
    local kind="$2"
    local target="$3"
    case "$kind" in
        hub) hub_is_connected "$pid" "$target" ;;
        file) file_is_open "$pid" "$target" ;;
        *) return 1 ;;
    esac
}

_kill_command() {
    local pid="$1"
    kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    sleep 0.05
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
}

_past_limit() {
    local now="$1"
    local start="$2"
    local limit="$3"
    awk -v now="$now" -v start="$start" -v limit="$limit" 'BEGIN { exit !(now - start >= limit) }'
}

_is_zombie() {
    local stat
    stat=$(cat /proc/"$1"/stat 2>/dev/null || true)
    [[ "${stat##*) }" == Z* ]]
}

run_bounded() {
    local startup_seconds="$1"
    local exchange_seconds="$2"
    local kind="$3"
    local target="$4"
    local started now pid ready_at="" status=0
    shift 4
    started=$(date +%s.%N)
    setsid "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if _is_zombie "$pid"; then
            break
        fi
        now=$(date +%s.%N)
        if [[ -z "$ready_at" ]]; then
            if bounded_is_ready "$pid" "$kind" "$target"; then
                ready_at=$now
            elif _past_limit "$now" "$started" "$startup_seconds"; then
                _kill_command "$pid"
                wait "$pid" 2>/dev/null || true
                printf 'error: command did not become ready\n' >&2
                return 2
            fi
        elif _past_limit "$now" "$ready_at" "$exchange_seconds"; then
            _kill_command "$pid"
            wait "$pid" 2>/dev/null || true
            printf 'error: exchange deadline exceeded\n' >&2
            return 2
        fi
        sleep 0.05
    done
    wait "$pid" || status=$?
    return "$status"
}
