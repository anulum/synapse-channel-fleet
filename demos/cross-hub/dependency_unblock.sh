#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — three-phase cross-hub dependency-unblock evidence ceremony
# Environment overrides: SYNAPSE_BIN, PYTHON_BIN, and COMMAND_TIMEOUT_SECONDS.
# COMMAND_TIMEOUT_SECONDS is the exchange deadline. It starts at hub contact,
# or when a command that does not use a hub opens its database file.

set -euo pipefail
umask 077

source "$(dirname -- "${BASH_SOURCE[0]}")/command_deadline.sh"

SYNAPSE_COMMAND=""
PYTHON_COMMAND=""
VALIDATOR=""
EXCHANGE_SECONDS=""
STARTUP_SECONDS=""
TOKEN_VALUE=""
ACTIVE_URI=""
ACTIVE_NAME=""
ACTIVE_TASK=""

usage() {
    cat <<'EOF'
Usage:
  dependency_unblock.sh producer --uri URI --db FILE --hub-id ID --run-id ID
      --name NAME --repo DIR --path FILE [--token-file FILE]
      [--synapse-bin COMMAND] [--python-bin COMMAND] [--validator FILE]
      [--timeout-seconds N]

  dependency_unblock.sh consumer --uri URI --db FILE --hub-id ID --run-id ID
      --name NAME --repo DIR --path FILE [--token-file FILE]
      [--synapse-bin COMMAND] [--python-bin COMMAND] [--validator FILE]
      [--timeout-seconds N]

  dependency_unblock.sh offline --producer-db FILE --consumer-db FILE
      --producer-hub ID --consumer-hub ID --run-id ID --out FILE
      --clock-skew PRODUCER_HUB=SECONDS --clock-skew CONSUMER_HUB=SECONDS
      [--skew-warn-seconds SECONDS]
      [--synapse-bin COMMAND] [--python-bin COMMAND] [--validator FILE]
      [--timeout-seconds N]

Run producer on hub B first, then consumer on hub A. Copy both hub databases
to the offline machine and run offline. The positive JSON verdict proves a
recorded release-to-claim `federation:dependency` edge. It does not claim that
hub A automatically imports hub B's board or grants work from remote state.

Only --token-file is accepted for secured live hubs; raw tokens are refused.

--timeout-seconds is the exchange deadline. It starts when the command first
connects to its hub, or when a command that does not use a hub opens its
database file. A command that never reaches that event is stopped after
the startup guard. A command that exits before either limit returns at once
and is not retried. A ws URI with no port uses 80, and a wss URI uses 443.
The waiter reads the Core command URI as --uri VALUE or --uri=VALUE.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

require_value() {
    local option="$1"
    local value="${2:-}"
    [[ -n "$value" ]] || die "$option requires a value"
}

valid_identifier() {
    local value="$1"
    [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]
}

require_command() {
    local command_name="$1"
    if [[ "$command_name" == *"/"* ]]; then
        [[ -x "$command_name" ]] || die "command is not executable: $command_name"
        return
    fi
    command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
}

configure_commands() {
    local synapse_bin="$1"
    local python_bin="$2"
    local validator="$3"
    local timeout_seconds="$4"
    [[ "$timeout_seconds" =~ ^[1-9][0-9]{0,2}$ ]] || die "--timeout-seconds must be 1..999"
    SYNAPSE_COMMAND="$synapse_bin"
    PYTHON_COMMAND="$python_bin"
    VALIDATOR="$validator"
    EXCHANGE_SECONDS="$timeout_seconds"
    STARTUP_SECONDS=180
    require_command "$SYNAPSE_COMMAND"
    require_command "$PYTHON_COMMAND"
    [[ -f "$VALIDATOR" && ! -L "$VALIDATOR" ]] \
        || die "validator must be a regular non-symlink file: $VALIDATOR"
    require_command setsid
    require_command date
    require_command awk
}

load_token() {
    local token_file="$1"
    local peer_label="$2"
    TOKEN_VALUE=""
    if [[ -z "$token_file" ]]; then
        return 0
    fi
    TOKEN_VALUE="$("$PYTHON_COMMAND" - "$token_file" "$peer_label" <<'PY'
from pathlib import Path
import sys

from synapse_fleet.token_source import TokenFileSource

material = TokenFileSource(Path(sys.argv[1]), sys.argv[2]).read()
if material.value is None:
    raise SystemExit("token file unexpectedly resolved to no token")
print(material.value, end="")
PY
)" || die "token file for $peer_label was refused"
}

run_synapse() {
    local uri
    uri="$(hub_uri_from_arguments "$@")"
    if [[ -n "$TOKEN_VALUE" ]]; then
        SYNAPSE_TOKEN="$TOKEN_VALUE" run_bounded \
            "$STARTUP_SECONDS" "$EXCHANGE_SECONDS" hub "$uri" "$SYNAPSE_COMMAND" "$@"
    else
        run_bounded "$STARTUP_SECONDS" "$EXCHANGE_SECONDS" hub "$uri" "$SYNAPSE_COMMAND" "$@"
    fi
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$ACTIVE_TASK" ]]; then
        run_synapse release "$ACTIVE_TASK" --uri "$ACTIVE_URI" --name "$ACTIVE_NAME" \
            >/dev/null 2>&1 || true
    fi
    TOKEN_VALUE=""
    exit "$status"
}
trap cleanup EXIT

verify_timeline() {
    local role="$1"
    local db="$2"
    local task="$3"
    local temporary
    temporary="$(mktemp "${TMPDIR:-/tmp}/synapse-cross-hub-timeline.XXXXXX")"
    if ! run_bounded "$STARTUP_SECONDS" "$EXCHANGE_SECONDS" file "$db" \
        "$SYNAPSE_COMMAND" event-query "$db" \
        "task $task timeline" --json >"$temporary"; then
        rm -f -- "$temporary"
        die "$role timeline query failed"
    fi
    if ! "$PYTHON_COMMAND" "$VALIDATOR" timeline "$temporary" "$role" "$task"; then
        rm -f -- "$temporary"
        die "$role timeline did not satisfy the cross-hub lifecycle contract"
    fi
    rm -f -- "$temporary"
}

live_phase() {
    local role="$1"
    shift
    local uri="" db="" hub_id="" run_id="" name="" repo="" claim_path="" token_file=""
    local synapse_bin="${SYNAPSE_BIN:-synapse}"
    local python_bin="${PYTHON_BIN:-python3}"
    local validator="${DEPENDENCY_VALIDATOR:-$(dirname -- "${BASH_SOURCE[0]}")/dependency_unblock_validate.py}"
    local timeout_seconds="${COMMAND_TIMEOUT_SECONDS:-20}"
    while (($#)); do
        case "$1" in
            --uri | --db | --hub-id | --run-id | --name | --repo | --path | --token-file | --synapse-bin | --python-bin | --validator | --timeout-seconds)
                require_value "$1" "${2:-}"
                case "$1" in
                    --uri) uri="$2" ;;
                    --db) db="$2" ;;
                    --hub-id) hub_id="$2" ;;
                    --run-id) run_id="$2" ;;
                    --name) name="$2" ;;
                    --repo) repo="$2" ;;
                    --path) claim_path="$2" ;;
                    --token-file) token_file="$2" ;;
                    --synapse-bin) synapse_bin="$2" ;;
                    --python-bin) python_bin="$2" ;;
                    --validator) validator="$2" ;;
                    --timeout-seconds) timeout_seconds="$2" ;;
                esac
                shift 2
                ;;
            --token) die "raw --token is forbidden; use --token-file" ;;
            --help) usage; return 0 ;;
            *) die "unknown $role option: $1" ;;
        esac
    done

    [[ "$uri" == ws://* || "$uri" == wss://* ]] \
        || die "$role requires a ws:// or wss:// --uri"
    [[ -f "$db" && ! -L "$db" ]] \
        || die "$role database must be a regular non-symlink file: $db"
    valid_identifier "$hub_id" || die "$role --hub-id is not a safe identifier"
    valid_identifier "$run_id" || die "$role --run-id is not a safe identifier"
    [[ -n "$name" ]] || die "$role requires --name"
    [[ -d "$repo" ]] || die "$role repository does not exist: $repo"
    [[ -n "$claim_path" ]] || die "$role requires --path"
    configure_commands "$synapse_bin" "$python_bin" "$validator" "$timeout_seconds"
    require_command git
    load_token "$token_file" "$hub_id"

    local repo_root task title
    repo_root="$(git -C "$repo" rev-parse --show-toplevel 2>/dev/null)" \
        || die "$role --repo is not a Git worktree"
    git -C "$repo_root" ls-files --error-unmatch -- "$claim_path" >/dev/null 2>&1 \
        || die "$role --path must name one tracked file relative to the Git root"
    task="${run_id}.${role}"
    title="Cross-hub ${role} for ${run_id}"

    if [[ "$role" == "producer" ]]; then
        run_synapse task declare "$task" --title "$title" --uri "$uri" --name "$name"
    else
        run_synapse task declare "$task" --title "$title" \
            --depends-on "${run_id}.producer" --uri "$uri" --name "$name"
    fi
    (
        cd "$repo_root"
        run_synapse git-claim "$task" --paths "$claim_path" --uri "$uri" \
            --name "$name" --auto-release-on manual
    )
    ACTIVE_URI="$uri"
    ACTIVE_NAME="$name"
    ACTIVE_TASK="$task"
    if [[ "$role" == "producer" ]]; then
        run_synapse task update "$task" --status "done" --uri "$uri" --name "$name"
    fi
    run_synapse release "$task" --uri "$uri" --name "$name"
    ACTIVE_TASK=""

    local claim_seq
    claim_seq="$(verify_timeline "$role" "$db" "$task")"
    printf '%s phase recorded: hub=%s task=%s claim_seq=%s released=yes\n' \
        "$role" "$hub_id" "$task" "$claim_seq"
    TOKEN_VALUE=""
}

prepare_output() {
    local target="$1"
    local parent
    parent="$(dirname -- "$target")"
    [[ -d "$parent" ]] || die "output directory does not exist: $parent"
    [[ ! -e "$target" && ! -L "$target" ]] \
        || die "output path must not already exist: $target"
}

offline_phase() {
    local producer_db="" consumer_db="" producer_hub="" consumer_hub="" run_id="" out=""
    local synapse_bin="${SYNAPSE_BIN:-synapse}"
    local python_bin="${PYTHON_BIN:-python3}"
    local validator="${DEPENDENCY_VALIDATOR:-$(dirname -- "${BASH_SOURCE[0]}")/dependency_unblock_validate.py}"
    local timeout_seconds="${COMMAND_TIMEOUT_SECONDS:-20}"
    local skew_warn_seconds="5"
    local -a clock_skew=()
    while (($#)); do
        case "$1" in
            --producer-db | --consumer-db | --producer-hub | --consumer-hub | --run-id | --out | --clock-skew | --skew-warn-seconds | --synapse-bin | --python-bin | --validator | --timeout-seconds)
                require_value "$1" "${2:-}"
                case "$1" in
                    --producer-db) producer_db="$2" ;;
                    --consumer-db) consumer_db="$2" ;;
                    --producer-hub) producer_hub="$2" ;;
                    --consumer-hub) consumer_hub="$2" ;;
                    --run-id) run_id="$2" ;;
                    --out) out="$2" ;;
                    --clock-skew) clock_skew+=("$2") ;;
                    --skew-warn-seconds) skew_warn_seconds="$2" ;;
                    --synapse-bin) synapse_bin="$2" ;;
                    --python-bin) python_bin="$2" ;;
                    --validator) validator="$2" ;;
                    --timeout-seconds) timeout_seconds="$2" ;;
                esac
                shift 2
                ;;
            --help) usage; return 0 ;;
            *) die "unknown offline option: $1" ;;
        esac
    done

    [[ -f "$producer_db" && ! -L "$producer_db" ]] \
        || die "producer database must be a regular non-symlink file"
    [[ -f "$consumer_db" && ! -L "$consumer_db" ]] \
        || die "consumer database must be a regular non-symlink file"
    valid_identifier "$producer_hub" || die "--producer-hub is not a safe identifier"
    valid_identifier "$consumer_hub" || die "--consumer-hub is not a safe identifier"
    [[ "$producer_hub" != "$consumer_hub" ]] \
        || die "producer and consumer hub ids must differ"
    valid_identifier "$run_id" || die "offline --run-id is not a safe identifier"
    [[ -n "$out" ]] || die "offline requires --out"
    [[ "$skew_warn_seconds" =~ ^([0-9]+([.][0-9]+)?|[.][0-9]+)$ ]] \
        || die "--skew-warn-seconds must be a finite non-negative number"
    local producer_skew_count=0 consumer_skew_count=0 measurement measured_hub
    for measurement in "${clock_skew[@]}"; do
        [[ "$measurement" == *=* ]] || die "--clock-skew must be HUB=SECONDS"
        measured_hub="${measurement%%=*}"
        case "$measured_hub" in
            "$producer_hub") ((producer_skew_count += 1)) ;;
            "$consumer_hub") ((consumer_skew_count += 1)) ;;
            *) die "--clock-skew names unexpected hub: $measured_hub" ;;
        esac
    done
    [[ "$producer_skew_count" == 1 && "$consumer_skew_count" == 1 ]] \
        || die "offline requires exactly one --clock-skew for each named hub"
    configure_commands "$synapse_bin" "$python_bin" "$validator" "$timeout_seconds"
    require_command ln
    prepare_output "$out"

    local consumer_task timeline claim_seq parent base temporary
    consumer_task="${run_id}.consumer"
    timeline="$(mktemp "${TMPDIR:-/tmp}/synapse-cross-hub-consumer.XXXXXX")"
    if ! run_bounded "$STARTUP_SECONDS" "$EXCHANGE_SECONDS" file "$consumer_db" \
        "$SYNAPSE_COMMAND" event-query "$consumer_db" \
        "task $consumer_task timeline" --json >"$timeline"; then
        rm -f -- "$timeline"
        die "consumer timeline query failed"
    fi
    if ! claim_seq="$("$PYTHON_COMMAND" "$VALIDATOR" timeline \
        "$timeline" consumer "$consumer_task")"; then
        rm -f -- "$timeline"
        die "consumer claim sequence was unavailable"
    fi
    rm -f -- "$timeline"

    parent="$(dirname -- "$out")"
    base="$(basename -- "$out")"
    temporary="$(mktemp "${parent}/.${base}.XXXXXX")"
    local -a command=(
        "$SYNAPSE_COMMAND" causality causes "$producer_db"
        "${consumer_hub}:${claim_seq}" --hub-id "$producer_hub"
        --peer "${consumer_hub}=${consumer_db}" --skew-warn-seconds "$skew_warn_seconds"
        --json
    )
    for measurement in "${clock_skew[@]}"; do
        command+=(--clock-skew "$measurement")
    done
    if ! run_bounded "$STARTUP_SECONDS" "$EXCHANGE_SECONDS" file "$producer_db" \
        "${command[@]}" >"$temporary"; then
        rm -f -- "$temporary"
        die "federated causality query failed"
    fi
    if ! "$PYTHON_COMMAND" "$VALIDATOR" verdict "$temporary" \
        "$producer_hub" "$consumer_hub" "$run_id"; then
        rm -f -- "$temporary"
        die "offline causality refused: expected federation dependency was not proven"
    fi
    chmod 0600 "$temporary"
    if ! ln -T -- "$temporary" "$out"; then
        rm -f -- "$temporary"
        die "output path became unavailable before publication: $out"
    fi
    rm -f -- "$temporary"
    printf 'dependency unblock verified: %s release -> %s claim verdict=%s\n' \
        "$producer_hub" "$consumer_hub" "$out"
}

main() {
    local phase="${1:-}"
    case "$phase" in
        producer | consumer) shift; live_phase "$phase" "$@" ;;
        offline) shift; offline_phase "$@" ;;
        --help | -h | "") usage ;;
        *) die "unknown phase: $phase" ;;
    esac
}

main "$@"
