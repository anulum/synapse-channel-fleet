#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — safe shell boundary for the cross-hub federated OTel ceremony

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    printf 'error: otel_federated_trace_common.sh must be sourced\n' >&2
    exit 2
fi

set -euo pipefail
umask 077

FLEET_COMMAND=""
PYTHON_COMMAND=""
VALIDATOR=""
COMMAND_TIMEOUT=""
WORK_DIR=""

FLEET_CONFIG=""
STATE_DIR=""
COLLECTOR_ENDPOINT=""
RECEIPT=""
COLLECTOR_CAPTURE=""
HOST_LABEL=""
OUT=""
SERVICE_NAME=""
ATTRIBUTE_PROFILE="structural"
MAX_STATUS_AGE="300"
MAX_CLOCK_SKEW="5"
OTEL_TIMEOUT="10"
SKEW_WARN_SECONDS="5"
FLEET_BIN="${FLEET_BIN:-synapse-fleet}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
VALIDATOR_PATH="${OTEL_CROSS_HUB_VALIDATOR:-$(dirname -- "${BASH_SOURCE[0]}")/otel_federated_trace_validate.py}"
TIMEOUT_SECONDS="${COMMAND_TIMEOUT_SECONDS:-60}"
declare -a HUBS=()
declare -a CLOCK_SKEWS=()
declare -A SEEN=()

usage() {
    cat <<'EOF'
Usage:
  otel_federated_trace.sh export --fleet-config FILE --state-dir DIR
      --collector-endpoint URL --receipt FILE --hub HUB --hub HUB
      [--service-name NAME] [--attribute-profile structural|diagnostic]
      [--max-status-age SECONDS]
      [--max-clock-skew SECONDS] [--otel-timeout SECONDS]

  otel_federated_trace.sh offline --receipt FILE --collector-capture FILE
      --host-label LABEL --clock-skew HUB=SECONDS --clock-skew HUB=SECONDS
      --out FILE [--skew-warn-seconds SECONDS]

Export runs one real Fleet sync cycle, exports the verified complete mirror via
the production OTLP adapter, and verifies the new receipt against the exact hub
set. Offline binds that receipt to the raw OTLP request body captured at the
collector and to one finite clock measurement per hub.

The structural profile is the default and omits owner, paths, free text, and
worktree attributes. Diagnostic is an explicit sensitive-data opt-in recorded
in the receipt and rechecked against the captured protobuf.

Every phase also accepts --fleet-bin, --python-bin, --validator, and
--timeout-seconds where applicable. The offline interpreter must contain the
installed Fleet package and its otel extra. Raw tokens, token files, arbitrary
collector commands, and collector headers are intentionally unsupported; peer
credentials belong in the owner-only versioned Fleet configuration.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

# The validator override was renamed. A value under the former name is refused,
# never silently ignored, so an operator script cannot keep a stale override.
if [[ -n "${OTEL_D3_VALIDATOR+set}" ]]; then
    die "OTEL_D3_VALIDATOR is no longer read; set OTEL_CROSS_HUB_VALIDATOR instead"
fi

require_value() {
    local option="$1"
    local value="${2:-}"
    [[ -n "$value" && "$value" != --* ]] || die "$option requires a value"
}

record_once() {
    local key="$1"
    [[ -z "${SEEN[$key]:-}" ]] || die "option --${key//_/-} may be supplied only once"
    SEEN[$key]=1
}

# These assignments intentionally populate globals consumed by the sourcing entrypoint.
# shellcheck disable=SC2034
parse_options() {
    while (($#)); do
        case "$1" in
            --hub)
                require_value "$1" "${2:-}"
                HUBS+=("$2")
                SEEN[hub]=1
                shift 2
                ;;
            --clock-skew)
                require_value "$1" "${2:-}"
                CLOCK_SKEWS+=("$2")
                SEEN[clock_skew]=1
                shift 2
                ;;
            --fleet-config | --state-dir | --collector-endpoint | --receipt | --collector-capture | --host-label | --out | --service-name | --attribute-profile | --max-status-age | --max-clock-skew | --otel-timeout | --skew-warn-seconds | --fleet-bin | --python-bin | --validator | --timeout-seconds)
                require_value "$1" "${2:-}"
                local key="${1#--}"
                key="${key//-/_}"
                record_once "$key"
                case "$key" in
                    fleet_config) FLEET_CONFIG="$2" ;;
                    state_dir) STATE_DIR="$2" ;;
                    collector_endpoint) COLLECTOR_ENDPOINT="$2" ;;
                    receipt) RECEIPT="$2" ;;
                    collector_capture) COLLECTOR_CAPTURE="$2" ;;
                    host_label) HOST_LABEL="$2" ;;
                    out) OUT="$2" ;;
                    service_name) SERVICE_NAME="$2" ;;
                    attribute_profile) ATTRIBUTE_PROFILE="$2" ;;
                    max_status_age) MAX_STATUS_AGE="$2" ;;
                    max_clock_skew) MAX_CLOCK_SKEW="$2" ;;
                    otel_timeout) OTEL_TIMEOUT="$2" ;;
                    skew_warn_seconds) SKEW_WARN_SECONDS="$2" ;;
                    fleet_bin) FLEET_BIN="$2" ;;
                    python_bin) PYTHON_BIN="$2" ;;
                    validator) VALIDATOR_PATH="$2" ;;
                    timeout_seconds) TIMEOUT_SECONDS="$2" ;;
                    *) die "internal option mapping error: $key" ;;
                esac
                shift 2
                ;;
            --token | --token-file | --collector-command | --collector-header | --capture-command)
                die "$1 is forbidden; use Fleet config credentials and operator-owned collector setup"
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
    local key candidate allowed
    for key in "${!SEEN[@]}"; do
        allowed=0
        for candidate in "$@"; do
            [[ "$key" == "$candidate" ]] && allowed=1
        done
        ((allowed == 1)) || die "--${key//_/-} is not valid for $phase"
    done
}

require_command() {
    local command_name="$1"
    if [[ "$command_name" == */* ]]; then
        [[ -x "$command_name" ]] || die "command is not executable: $command_name"
        return
    fi
    command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
}

configure_common() {
    [[ "$TIMEOUT_SECONDS" =~ ^[1-9][0-9]{0,3}$ ]] \
        || die "--timeout-seconds must be an integer from 1 to 9999"
    COMMAND_TIMEOUT="${TIMEOUT_SECONDS}s"
    require_command timeout
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/synapse-cross-hub-otel.XXXXXX")"
}

configure_fleet() {
    configure_common
    FLEET_COMMAND="$FLEET_BIN"
    require_command "$FLEET_COMMAND"
}

configure_validator() {
    configure_common
    PYTHON_COMMAND="$PYTHON_BIN"
    VALIDATOR="$VALIDATOR_PATH"
    require_command "$PYTHON_COMMAND"
    timeout "$COMMAND_TIMEOUT" "$PYTHON_COMMAND" -c \
        'import synapse_fleet; from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest' \
        >/dev/null 2>&1 \
        || die "offline Python must contain SYNAPSE Fleet with the otel extra"
    [[ -f "$VALIDATOR" && ! -L "$VALIDATOR" ]] \
        || die "validator must be a regular non-symlink file: $VALIDATOR"
}

valid_identifier() {
    [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]
}

validate_hubs() {
    ((${#HUBS[@]} >= 2)) || die "export requires at least two --hub values"
    local hub existing
    declare -A known=()
    for hub in "${HUBS[@]}"; do
        valid_identifier "$hub" || die "unsafe hub id: $hub"
        existing="${known[$hub]:-}"
        [[ -z "$existing" ]] || die "duplicate --hub: $hub"
        known[$hub]=1
    done
}

validate_attribute_profile() {
    [[ "$ATTRIBUTE_PROFILE" == "structural" || "$ATTRIBUTE_PROFILE" == "diagnostic" ]] \
        || die "--attribute-profile must be structural or diagnostic"
}

prepare_new_path() {
    local target="$1"
    local parent
    parent="$(dirname -- "$target")"
    [[ -d "$parent" && ! -L "$parent" ]] || die "output directory must be a real directory"
    [[ ! -e "$target" && ! -L "$target" ]] || die "output path already exists: $target"
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
    exit "$status"
}
trap cleanup EXIT
