#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub real federated trace to one OTLP collector

set -euo pipefail
umask 077

OTEL_DEMO_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly OTEL_DEMO_DIR
readonly OTEL_DEMO_COMMON="$OTEL_DEMO_DIR/otel_federated_trace_common.sh"
if [[ ! -f "$OTEL_DEMO_COMMON" || -L "$OTEL_DEMO_COMMON" ]]; then
    printf 'error: common library must be a regular non-symlink file: %s\n' \
        "$OTEL_DEMO_COMMON" >&2
    exit 2
fi
# shellcheck source=otel_federated_trace_common.sh
source "$OTEL_DEMO_COMMON"

export_phase() {
    assert_allowed export fleet_config state_dir collector_endpoint receipt hub service_name \
        attribute_profile max_status_age max_clock_skew otel_timeout fleet_bin timeout_seconds
    configure_fleet
    validate_hubs
    validate_attribute_profile
    [[ -f "$FLEET_CONFIG" && ! -L "$FLEET_CONFIG" ]] \
        || die "--fleet-config must be a regular non-symlink file"
    [[ -n "$STATE_DIR" ]] || die "--state-dir is required"
    [[ -n "$COLLECTOR_ENDPOINT" ]] || die "--collector-endpoint is required"
    [[ -n "$RECEIPT" ]] || die "--receipt is required"
    prepare_new_path "$RECEIPT"

    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" sync run --config "$FLEET_CONFIG" --once \
        >"$WORK_DIR/sync.log" 2>&1 \
        || die "Fleet sync did not complete before export"
    [[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]] \
        || die "configured sync did not produce the expected real state directory"

    local -a export_args=(
        otel export --state-dir "$STATE_DIR" --endpoint "$COLLECTOR_ENDPOINT"
        --receipt "$RECEIPT" --timeout "$OTEL_TIMEOUT"
        --max-status-age "$MAX_STATUS_AGE" --max-clock-skew "$MAX_CLOCK_SKEW"
        --require-federation-link --attribute-profile "$ATTRIBUTE_PROFILE"
    )
    if [[ -n "$SERVICE_NAME" ]]; then
        export_args+=(--service-name "$SERVICE_NAME")
    fi
    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" "${export_args[@]}" \
        >"$WORK_DIR/export.log" 2>&1 \
        || {
            cat "$WORK_DIR/export.log" >&2
            die "federated OTLP export failed"
        }

    local -a verify_args=(otel verify --receipt "$RECEIPT" --require-federation-link)
    local hub
    for hub in "${HUBS[@]}"; do
        verify_args+=(--expect-hub "$hub")
    done
    timeout "$COMMAND_TIMEOUT" "$FLEET_COMMAND" "${verify_args[@]}" \
        || die "export receipt does not match the exact requested hub set"
    printf 'export passed; save the collector raw OTLP request body mode 0600, then run offline.\n'
}

offline_phase() {
    assert_allowed offline receipt collector_capture host_label out clock_skew \
        skew_warn_seconds python_bin validator timeout_seconds
    configure_validator
    [[ -n "$RECEIPT" && -n "$COLLECTOR_CAPTURE" && -n "$HOST_LABEL" && -n "$OUT" ]] \
        || die "offline requires --receipt, --collector-capture, --host-label, and --out"
    ((${#CLOCK_SKEWS[@]} >= 2)) || die "offline requires one --clock-skew per receipt hub"
    prepare_new_path "$OUT"
    local -a skew_args=()
    local measurement
    for measurement in "${CLOCK_SKEWS[@]}"; do
        skew_args+=(--clock-skew "$measurement")
    done
    timeout "$COMMAND_TIMEOUT" "$PYTHON_COMMAND" "$VALIDATOR" \
        --receipt "$RECEIPT" --collector-capture "$COLLECTOR_CAPTURE" \
        --host-label "$HOST_LABEL" "${skew_args[@]}" \
        --skew-warn-seconds "$SKEW_WARN_SECONDS" --out "$OUT"
}

main() {
    (($# >= 1)) || {
        usage
        return 2
    }
    local phase="$1"
    shift
    parse_options "$@"
    case "$phase" in
        export) export_phase ;;
        offline) offline_phase ;;
        help | --help) usage ;;
        *) die "unknown phase: $phase" ;;
    esac
}

main "$@"
