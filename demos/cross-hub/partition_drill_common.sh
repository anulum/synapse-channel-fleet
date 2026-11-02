# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition-drill safe shell boundary
# shellcheck shell=bash

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    printf 'error: partition_drill_common.sh must be sourced by partition_drill.sh\n' >&2
    exit 2
fi

set -euo pipefail
umask 077

SYNAPSE_COMMAND=""
FLEET_COMMAND=""
PYTHON_COMMAND=""
VALIDATOR=""
COMMAND_TIMEOUT=""
WORK_DIR=""
REPO_ROOT=""
CAPTURE_RC=0

RUN_ID=""
NAMESPACE=""
EDGE_HUB=""
PEER_HUB=""
HOST_LABEL=""
OUT=""
EDGE_URI=""
PEER_URI=""
PEER_DB=""
FLEET_CONFIG=""
STATE_DIR=""
REPO=""
CLAIM_PATH=""
EDGE_TOKEN_FILE=""
PEER_TOKEN_FILE=""
BASELINE_RECEIPT=""
PEER_RELEASE_RECEIPT=""
PARTITION_RECEIPT=""
HEAL_RECEIPT=""
SKEW_WARN_SECONDS="5"
SYNAPSE_BIN="${SYNAPSE_BIN:-synapse}"
FLEET_BIN="${FLEET_BIN:-synapse-fleet}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
VALIDATOR_PATH="${PARTITION_VALIDATOR:-$(dirname -- "${BASH_SOURCE[0]}")/partition_drill_validate.py}"
TIMEOUT_SECONDS="${COMMAND_TIMEOUT_SECONDS:-20}"
declare -a CLOCK_SKEW=()
declare -a ACTIVE_CLAIM_URIS=()
declare -a ACTIVE_CLAIM_NAMES=()
declare -a ACTIVE_CLAIM_TOKEN_FILES=()
declare -a ACTIVE_CLAIM_TASKS=()
declare -A SEEN=()

usage() {
    cat <<'EOF'
Usage:
  partition_drill.sh baseline --run-id ID --namespace NS --edge-hub ID
      --peer-hub ID --edge-uri URI --peer-uri URI --fleet-config FILE
      --state-dir DIR --repo DIR --path FILE --host-label LABEL --out FILE
      [--edge-token-file FILE] [--peer-token-file FILE]

  # Drop the named link outside this script, then run on the peer host:
  partition_drill.sh peer-release --run-id ID --namespace NS --edge-hub ID
      --peer-hub ID --peer-uri URI --peer-db FILE --host-label LABEL --out FILE
      [--peer-token-file FILE]

  partition_drill.sh partition --run-id ID --namespace NS --edge-hub ID
      --peer-hub ID --edge-uri URI --fleet-config FILE --state-dir DIR
      --repo DIR --path FILE --host-label LABEL --out FILE
      [--edge-token-file FILE]

  # Restore the same link outside this script, then run:
  partition_drill.sh heal --run-id ID --namespace NS --edge-hub ID
      --peer-hub ID --edge-uri URI --fleet-config FILE --state-dir DIR
      --repo DIR --path FILE --host-label LABEL --out FILE
      [--edge-token-file FILE]

  partition_drill.sh offline --baseline FILE --peer-release FILE
      --partition FILE --heal FILE --clock-skew EDGE_HUB=SECONDS
      --clock-skew PEER_HUB=SECONDS --out FILE
      [--skew-warn-seconds SECONDS]

Every live phase also accepts --synapse-bin, --python-bin, --validator, and
--timeout-seconds. Edge phases additionally accept --fleet-bin. Raw tokens and
arbitrary drop/heal commands are intentionally unsupported. Use dedicated demo
hubs and an operator-controlled link.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

require_value() {
    local option="$1"
    local value="${2:-}"
    [[ -n "$value" && "$value" != --* ]] || die "$option requires a value"
}

valid_identifier() {
    local value="$1"
    [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]
}

require_command() {
    local command_name="$1"
    if [[ "$command_name" == */* ]]; then
        [[ -x "$command_name" ]] || die "command is not executable: $command_name"
        return
    fi
    command -v "$command_name" >/dev/null 2>&1 \
        || die "required command not found: $command_name"
}

record_option() {
    local key="$1"
    [[ -z "${SEEN[$key]:-}" ]] || die "option --${key//_/-} may be supplied only once"
    SEEN[$key]=1
}

# These assignments intentionally populate globals consumed by the sourcing entrypoint.
# shellcheck disable=SC2034
parse_options() {
    while (($#)); do
        case "$1" in
            --clock-skew)
                require_value "$1" "${2:-}"
                CLOCK_SKEW+=("$2")
                SEEN[clock_skew]=1
                shift 2
                ;;
            --run-id | --namespace | --edge-hub | --peer-hub | --host-label | --out | --edge-uri | --peer-uri | --peer-db | --fleet-config | --state-dir | --repo | --path | --edge-token-file | --peer-token-file | --baseline | --peer-release | --partition | --heal | --skew-warn-seconds | --synapse-bin | --fleet-bin | --python-bin | --validator | --timeout-seconds)
                require_value "$1" "${2:-}"
                local key="${1#--}"
                key="${key//-/_}"
                record_option "$key"
                case "$key" in
                    run_id) RUN_ID="$2" ;;
                    namespace) NAMESPACE="$2" ;;
                    edge_hub) EDGE_HUB="$2" ;;
                    peer_hub) PEER_HUB="$2" ;;
                    host_label) HOST_LABEL="$2" ;;
                    out) OUT="$2" ;;
                    edge_uri) EDGE_URI="$2" ;;
                    peer_uri) PEER_URI="$2" ;;
                    peer_db) PEER_DB="$2" ;;
                    fleet_config) FLEET_CONFIG="$2" ;;
                    state_dir) STATE_DIR="$2" ;;
                    repo) REPO="$2" ;;
                    path) CLAIM_PATH="$2" ;;
                    edge_token_file) EDGE_TOKEN_FILE="$2" ;;
                    peer_token_file) PEER_TOKEN_FILE="$2" ;;
                    baseline) BASELINE_RECEIPT="$2" ;;
                    peer_release) PEER_RELEASE_RECEIPT="$2" ;;
                    partition) PARTITION_RECEIPT="$2" ;;
                    heal) HEAL_RECEIPT="$2" ;;
                    skew_warn_seconds) SKEW_WARN_SECONDS="$2" ;;
                    synapse_bin) SYNAPSE_BIN="$2" ;;
                    fleet_bin) FLEET_BIN="$2" ;;
                    python_bin) PYTHON_BIN="$2" ;;
                    validator) VALIDATOR_PATH="$2" ;;
                    timeout_seconds) TIMEOUT_SECONDS="$2" ;;
                    *) die "internal option mapping error: $key" ;;
                esac
                shift 2
                ;;
            --token | --edge-token | --peer-token | --drop-command | --heal-command)
                die "$1 is forbidden; use token files and control the link outside this script"
                ;;
            --help)
                usage
                exit 0
                ;;
            *) die "unknown option: $1" ;;
        esac
    done
}

assert_allowed() {
    local phase="$1"
    shift
    local key allowed match
    for key in "${!SEEN[@]}"; do
        match=0
        for allowed in "$@"; do
            if [[ "$key" == "$allowed" ]]; then
                match=1
                break
            fi
        done
        ((match == 1)) || die "--${key//_/-} is not valid for $phase"
    done
}

configure_validator() {
    [[ "$TIMEOUT_SECONDS" =~ ^[1-9][0-9]{0,2}$ ]] \
        || die "--timeout-seconds must be an integer from 1 to 999"
    PYTHON_COMMAND="$PYTHON_BIN"
    VALIDATOR="$VALIDATOR_PATH"
    COMMAND_TIMEOUT="${TIMEOUT_SECONDS}s"
    require_command "$PYTHON_COMMAND"
    [[ -f "$VALIDATOR" && ! -L "$VALIDATOR" ]] \
        || die "validator must be a regular non-symlink file: $VALIDATOR"
    require_command timeout
}

configure_core() {
    configure_validator
    SYNAPSE_COMMAND="$SYNAPSE_BIN"
    require_command "$SYNAPSE_COMMAND"
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/synapse-cross-hub-partition.XXXXXX")"
}

configure_live() {
    configure_core
    FLEET_COMMAND="$FLEET_BIN"
    require_command "$FLEET_COMMAND"
}

validate_token_file() {
    local path="$1"
    local label="$2"
    [[ -z "$path" ]] && return 0
    "$PYTHON_COMMAND" - "$path" "$label" <<'PY'
from pathlib import Path
import sys

from synapse_fleet.token_source import TokenFileSource

TokenFileSource(Path(sys.argv[1]), sys.argv[2]).read()
PY
}

validate_live_identity() {
    valid_identifier "$RUN_ID" || die "--run-id is not a safe identifier"
    valid_identifier "$NAMESPACE" || die "--namespace is not a safe identifier"
    ((${#NAMESPACE} <= 48)) || die "--namespace must be at most 48 characters"
    valid_identifier "$EDGE_HUB" || die "--edge-hub is not a safe identifier"
    valid_identifier "$PEER_HUB" || die "--peer-hub is not a safe identifier"
    [[ "$EDGE_HUB" != "$PEER_HUB" ]] || die "edge and peer hub ids must differ"
    [[ -n "$HOST_LABEL" ]] || die "--host-label is required"
    [[ -n "$OUT" ]] || die "--out is required"
}

validate_uri() {
    local uri="$1"
    local label="$2"
    [[ "$uri" == ws://* || "$uri" == wss://* ]] \
        || die "$label must be an absolute ws:// or wss:// URI"
}

resolve_repo() {
    [[ -d "$REPO" ]] || die "repository does not exist: $REPO"
    REPO_ROOT="$(git -C "$REPO" rev-parse --show-toplevel 2>/dev/null)" \
        || die "--repo is not a Git worktree"
    git -C "$REPO_ROOT" ls-files --error-unmatch -- "$CLAIM_PATH" >/dev/null 2>&1 \
        || die "--path must name one tracked file relative to the Git root"
}

run_synapse() {
    local token_file="$1"
    shift
    local -a token_args=()
    if [[ -n "$token_file" ]]; then
        token_args=(--token-file "$token_file")
    fi
    timeout "$COMMAND_TIMEOUT" "$SYNAPSE_COMMAND" "$@" "${token_args[@]}"
}

capture_git_claim() {
    local uri="$1"
    local name="$2"
    local token_file="$3"
    local task_id="$4"
    local output="$5"
    set +e
    (
        cd "$REPO_ROOT"
        run_synapse "$token_file" git-claim "$task_id" --paths "$CLAIM_PATH" \
            --uri "$uri" --name "$name" --auto-release-on manual
    ) >"$output" 2>&1
    CAPTURE_RC=$?
    set -e
}

capture_release() {
    local uri="$1"
    local name="$2"
    local token_file="$3"
    local task_id="$4"
    local output="$5"
    set +e
    run_synapse "$token_file" release "$task_id" --uri "$uri" --name "$name" \
        >"$output" 2>&1
    # The sourcing entrypoint inspects the captured status immediately.
    # shellcheck disable=SC2034
    CAPTURE_RC=$?
    set -e
}

register_active_claim() {
    ACTIVE_CLAIM_URIS+=("$1")
    ACTIVE_CLAIM_NAMES+=("$2")
    ACTIVE_CLAIM_TOKEN_FILES+=("$3")
    ACTIVE_CLAIM_TASKS+=("$4")
}

forget_active_claim() {
    local task_id="$1"
    local index
    for index in "${!ACTIVE_CLAIM_TASKS[@]}"; do
        if [[ "${ACTIVE_CLAIM_TASKS[$index]}" == "$task_id" ]]; then
            unset 'ACTIVE_CLAIM_URIS[index]'
            unset 'ACTIVE_CLAIM_NAMES[index]'
            unset 'ACTIVE_CLAIM_TOKEN_FILES[index]'
            unset 'ACTIVE_CLAIM_TASKS[index]'
            return 0
        fi
    done
    die "internal cleanup registry lost claim: $task_id"
}

sync_capture() {
    local stem="$1"
    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" sync run --config "$FLEET_CONFIG" --once \
        >"$WORK_DIR/${stem}-sync.log" 2>&1 \
        || die "$stem Fleet sync command failed before writing status"
    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" sync status --state-dir "$STATE_DIR" --json \
        >"$WORK_DIR/${stem}-status.json" \
        || die "$stem Fleet status could not be read"
    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" observed --state-dir "$STATE_DIR" --json \
        >"$WORK_DIR/${stem}-observed.json" \
        || die "$stem Fleet observed view could not be read"
}

run_validator() {
    timeout "$COMMAND_TIMEOUT" "$PYTHON_COMMAND" "$VALIDATOR" "$@"
}

cleanup() {
    local status=$?
    trap - EXIT
    local index
    for index in "${!ACTIVE_CLAIM_TASKS[@]}"; do
        run_synapse "${ACTIVE_CLAIM_TOKEN_FILES[$index]}" release \
            "${ACTIVE_CLAIM_TASKS[$index]}" --uri "${ACTIVE_CLAIM_URIS[$index]}" \
            --name "${ACTIVE_CLAIM_NAMES[$index]}" >/dev/null 2>&1 || true
    done
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
    exit "$status"
}
trap cleanup EXIT
