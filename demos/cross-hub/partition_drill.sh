#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator-phased cross-hub partition/heal evidence ceremony

set -euo pipefail
umask 077

PARTITION_DRILL_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly PARTITION_DRILL_DIR
readonly PARTITION_DRILL_COMMON="$PARTITION_DRILL_DIR/partition_drill_common.sh"
if [[ ! -f "$PARTITION_DRILL_COMMON" || -L "$PARTITION_DRILL_COMMON" ]]; then
    printf 'error: common library must be a regular non-symlink file: %s\n' \
        "$PARTITION_DRILL_COMMON" >&2
    exit 2
fi
# shellcheck source=partition_drill_common.sh
source "$PARTITION_DRILL_COMMON"

baseline_phase() {
    assert_allowed baseline run_id namespace edge_hub peer_hub edge_uri peer_uri \
        fleet_config state_dir repo path host_label out edge_token_file peer_token_file \
        synapse_bin fleet_bin python_bin validator timeout_seconds
    configure_live
    validate_live_identity
    validate_uri "$EDGE_URI" "--edge-uri"
    validate_uri "$PEER_URI" "--peer-uri"
    [[ -f "$FLEET_CONFIG" && ! -L "$FLEET_CONFIG" ]] \
        || die "--fleet-config must be a regular non-symlink file"
    [[ -n "$STATE_DIR" ]] || die "--state-dir is required"
    [[ -n "$CLAIM_PATH" ]] || die "--path is required"
    validate_token_file "$EDGE_TOKEN_FILE" "$EDGE_HUB"
    validate_token_file "$PEER_TOKEN_FILE" "$PEER_HUB"
    resolve_repo

    local edge_name="${NAMESPACE}/edge"
    local peer_name="${NAMESPACE}/peer"
    local contest_task="${RUN_ID}.contest"
    local denial_task="${RUN_ID}.baseline-denial"
    local peer_output="$WORK_DIR/peer-claim.txt"
    local denial_output="$WORK_DIR/edge-denial.txt"

    capture_git_claim "$PEER_URI" "$peer_name" "$PEER_TOKEN_FILE" \
        "$contest_task" "$peer_output"
    ((CAPTURE_RC == 0)) || die "peer contest claim was not granted"
    register_active_claim "$PEER_URI" "$peer_name" "$PEER_TOKEN_FILE" "$contest_task"

    local found=0
    for _attempt in {1..20}; do
        capture_git_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
            "$denial_task" "$denial_output"
        if ((CAPTURE_RC == 1)) && grep -Fqx -- "claim denied for '$denial_task': claim refused: this hub does not own namespace '$NAMESPACE' (partitioned)" "$denial_output"; then
            found=1
            break
        fi
        if ((CAPTURE_RC == 0)); then
            register_active_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" "$denial_task"
            capture_release "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
                "$denial_task" "$WORK_DIR/early-grant-release.txt"
            ((CAPTURE_RC == 0)) || die "could not release an early edge grant"
            forget_active_claim "$denial_task"
        else
            die "edge probe failed without the expected partitioned refusal"
        fi
        sleep 0.5
    done
    ((found == 1)) || die "edge watch did not observe the peer contest"

    sync_capture baseline
    run_validator baseline --run-id "$RUN_ID" --namespace "$NAMESPACE" \
        --edge-hub "$EDGE_HUB" --peer-hub "$PEER_HUB" --host-label "$HOST_LABEL" \
        --config "$FLEET_CONFIG" --state-dir "$STATE_DIR" \
        --peer-claim-output "$peer_output" --edge-denial-output "$denial_output" \
        --status "$WORK_DIR/baseline-status.json" \
        --observed "$WORK_DIR/baseline-observed.json" --out "$OUT"
    forget_active_claim "$contest_task"
    printf 'baseline passed; peer contest remains active. Drop the named link, then run peer-release.\n'
}

peer_release_phase() {
    assert_allowed peer-release run_id namespace edge_hub peer_hub peer_uri peer_db \
        host_label out peer_token_file synapse_bin python_bin validator timeout_seconds
    configure_core
    validate_live_identity
    validate_uri "$PEER_URI" "--peer-uri"
    [[ -f "$PEER_DB" && ! -L "$PEER_DB" ]] \
        || die "--peer-db must be a regular non-symlink file"
    validate_token_file "$PEER_TOKEN_FILE" "$PEER_HUB"
    local peer_name="${NAMESPACE}/peer"
    local contest_task="${RUN_ID}.contest"
    local release_output="$WORK_DIR/peer-release.txt"
    capture_release "$PEER_URI" "$peer_name" "$PEER_TOKEN_FILE" \
        "$contest_task" "$release_output"
    ((CAPTURE_RC == 0)) || die "peer contest release failed"
    timeout "$COMMAND_TIMEOUT" "$SYNAPSE_COMMAND" event-query "$PEER_DB" \
        "task $contest_task timeline" --json >"$WORK_DIR/peer-timeline.json" \
        || die "peer timeline could not be read"
    run_validator peer-release --run-id "$RUN_ID" --namespace "$NAMESPACE" \
        --edge-hub "$EDGE_HUB" --peer-hub "$PEER_HUB" --host-label "$HOST_LABEL" \
        --release-output "$release_output" --timeline "$WORK_DIR/peer-timeline.json" \
        --out "$OUT"
    printf 'peer release passed; keep the link down and run partition on the edge host.\n'
}

partition_phase() {
    assert_allowed partition run_id namespace edge_hub peer_hub edge_uri fleet_config \
        state_dir repo path host_label out edge_token_file synapse_bin fleet_bin python_bin \
        validator timeout_seconds
    configure_live
    validate_live_identity
    validate_uri "$EDGE_URI" "--edge-uri"
    [[ -f "$FLEET_CONFIG" && ! -L "$FLEET_CONFIG" ]] \
        || die "--fleet-config must be a regular non-symlink file"
    [[ -n "$STATE_DIR" ]] || die "--state-dir is required"
    [[ -n "$CLAIM_PATH" ]] || die "--path is required"
    validate_token_file "$EDGE_TOKEN_FILE" "$EDGE_HUB"
    resolve_repo
    local edge_name="${NAMESPACE}/edge"
    local denial_task="${RUN_ID}.partition-denial"
    local denial_output="$WORK_DIR/partition-denial.txt"
    capture_git_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
        "$denial_task" "$denial_output"
    if ((CAPTURE_RC == 0)); then
        register_active_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" "$denial_task"
        capture_release "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
            "$denial_task" "$WORK_DIR/unexpected-grant-release.txt"
        ((CAPTURE_RC == 0)) || die "edge granted during the partition and release failed"
        forget_active_claim "$denial_task"
        die "edge granted during the partition"
    fi
    ((CAPTURE_RC == 1)) || die "edge probe failed without a claim decision"
    sync_capture partition
    run_validator partition --run-id "$RUN_ID" --namespace "$NAMESPACE" \
        --edge-hub "$EDGE_HUB" --peer-hub "$PEER_HUB" --host-label "$HOST_LABEL" \
        --config "$FLEET_CONFIG" --state-dir "$STATE_DIR" \
        --edge-denial-output "$denial_output" --status "$WORK_DIR/partition-status.json" \
        --observed "$WORK_DIR/partition-observed.json" --out "$OUT"
    printf 'partition passed; restore the same link, then run heal.\n'
}

heal_phase() {
    assert_allowed heal run_id namespace edge_hub peer_hub edge_uri fleet_config state_dir \
        repo path host_label out edge_token_file synapse_bin fleet_bin python_bin validator \
        timeout_seconds
    configure_live
    validate_live_identity
    validate_uri "$EDGE_URI" "--edge-uri"
    [[ -f "$FLEET_CONFIG" && ! -L "$FLEET_CONFIG" ]] \
        || die "--fleet-config must be a regular non-symlink file"
    [[ -n "$STATE_DIR" ]] || die "--state-dir is required"
    [[ -n "$CLAIM_PATH" ]] || die "--path is required"
    validate_token_file "$EDGE_TOKEN_FILE" "$EDGE_HUB"
    resolve_repo
    local edge_name="${NAMESPACE}/edge"
    local heal_task="${RUN_ID}.heal-grant"
    local grant_output="$WORK_DIR/heal-grant.txt"
    local granted=0
    for _attempt in {1..20}; do
        capture_git_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
            "$heal_task" "$grant_output"
        if ((CAPTURE_RC == 0)); then
            granted=1
            break
        fi
        if ((CAPTURE_RC != 1)) || ! grep -Fqx -- "claim denied for '$heal_task': claim refused: this hub does not own namespace '$NAMESPACE' (partitioned)" "$grant_output"; then
            die "heal probe failed without the retained partitioned refusal"
        fi
        sleep 0.5
    done
    ((granted == 1)) || die "edge did not resume grants after the link healed"
    register_active_claim "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" "$heal_task"
    local release_output="$WORK_DIR/heal-release.txt"
    capture_release "$EDGE_URI" "$edge_name" "$EDGE_TOKEN_FILE" \
        "$heal_task" "$release_output"
    ((CAPTURE_RC == 0)) || die "healed edge probe could not be released"
    forget_active_claim "$heal_task"
    sync_capture heal
    sync_capture settled
    run_validator heal --run-id "$RUN_ID" --namespace "$NAMESPACE" \
        --edge-hub "$EDGE_HUB" --peer-hub "$PEER_HUB" --host-label "$HOST_LABEL" \
        --config "$FLEET_CONFIG" --state-dir "$STATE_DIR" \
        --edge-grant-output "$grant_output" --edge-release-output "$release_output" \
        --status "$WORK_DIR/heal-status.json" --observed "$WORK_DIR/heal-observed.json" \
        --settled-status "$WORK_DIR/settled-status.json" \
        --settled-observed "$WORK_DIR/settled-observed.json" --out "$OUT"
    printf 'heal passed; copy all four receipts to the offline verifier.\n'
}

offline_phase() {
    assert_allowed offline baseline peer_release partition heal clock_skew skew_warn_seconds out \
        python_bin validator timeout_seconds
    configure_validator
    [[ -n "$BASELINE_RECEIPT" && -n "$PEER_RELEASE_RECEIPT" \
        && -n "$PARTITION_RECEIPT" && -n "$HEAL_RECEIPT" ]] \
        || die "offline requires all four phase receipts"
    [[ -n "$OUT" ]] || die "--out is required"
    ((${#CLOCK_SKEW[@]} == 2)) || die "offline requires exactly two --clock-skew values"
    local -a skew_args=()
    local measurement
    for measurement in "${CLOCK_SKEW[@]}"; do
        skew_args+=(--clock-skew "$measurement")
    done
    run_validator offline --baseline "$BASELINE_RECEIPT" \
        --peer-release "$PEER_RELEASE_RECEIPT" --partition "$PARTITION_RECEIPT" \
        --heal "$HEAL_RECEIPT" "${skew_args[@]}" \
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
        baseline) baseline_phase ;;
        peer-release) peer_release_phase ;;
        partition) partition_phase ;;
        heal) heal_phase ;;
        offline) offline_phase ;;
        help | --help) usage ;;
        *) die "unknown phase: $phase" ;;
    esac
}

main "$@"
