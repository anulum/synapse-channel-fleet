# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — package timing cache selection
# shellcheck shell=bash
set -euo pipefail

snapshot=timing-cache/timings.json
baseline=.github/ci-shard-baseline.json
production_prefix=fleet-ci-junit-v1-main-

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

request_cache() {
    local key prefix=
    local attempt="$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
    if [[ "$GITHUB_EVENT_NAME" != workflow_dispatch ]]; then
        key="fleet-ci-junit-v1-lookup-$attempt"
        prefix=$production_prefix
    else
        [[ "$GITHUB_REF" == refs/heads/main ]] || fail "Timing measurements require main."
        [[ "$MEASUREMENT_SHA" =~ ^[0-9a-f]{40}$ && "$MEASUREMENT_SHA" == "$GITHUB_SHA" ]] ||
            fail "Timing measurements require the reviewed main commit SHA."
        [[ "$PACKAGE_SHARDS" == 2 ]] || fail "Timing measurements require two shards."
        case "$TIMING_HISTORY" in
            cold)
                [[ -z "$WARM_RUN_ATTEMPT" && -z "$WARM_SHA256" ]] ||
                    fail "Cold timing measurements require empty warm inputs."
                key="fleet-ci-junit-v1-fc11-cold-$attempt"
                ;;
            warm)
                [[ "$WARM_RUN_ATTEMPT" =~ ^[1-9][0-9]*-[1-9][0-9]*$ &&
                    "$WARM_SHA256" =~ ^[0-9a-f]{64}$ ]] ||
                    fail "Warm timing measurements require an exact run, attempt, and SHA-256."
                key="$production_prefix$WARM_RUN_ATTEMPT"
                ;;
            *) fail "Select cold or warm timing history." ;;
        esac
    fi
    printf 'key=%s\nrestore_prefix=%s\n' "$key" "$prefix" >> "$GITHUB_OUTPUT"
}

select_snapshot() {
    if [[ "$GITHUB_EVENT_NAME" != workflow_dispatch ]]; then
        mkdir -p timing-cache
        if [[ ! -e "$snapshot" && ! -L "$snapshot" ]]; then
            cp -- "$baseline" "$snapshot"
            echo 'Fleet CI is using the committed package baseline.'
        fi
        return
    fi

    [[ -n "$TIMING_CACHE_KEY" && "$TIMING_CACHE_PRIMARY_KEY" == "$TIMING_CACHE_KEY" ]] ||
        fail "Cache lookup did not use the requested timing key."
    [[ ! -L timing-cache && ! -L "$snapshot" ]] ||
        fail "Unexpected symbolic link in the timing cache."

    case "$TIMING_HISTORY" in
        cold)
            [[ -z "$TIMING_CACHE_MATCHED_KEY" && "$TIMING_CACHE_HIT" != true &&
                ! -e "$snapshot" ]] || fail "Cold timing cache lookup restored an entry."
            mkdir -p timing-cache
            git show "$GITHUB_SHA:$baseline" > "$snapshot"
            ;;
        warm)
            [[ "$TIMING_CACHE_HIT" == true && "$TIMING_CACHE_MATCHED_KEY" == "$TIMING_CACHE_KEY" &&
                -f "$snapshot" ]] || fail "Warm timing cache lookup requires an exact hit."
            ;;
        *) fail "Select cold or warm timing history." ;;
    esac

    local digest
    read -r digest _ < <(sha256sum -- "$snapshot")
    if [[ "$TIMING_HISTORY" == warm && "$digest" != "$WARM_SHA256" ]]; then
        fail "Restored warm timing snapshot SHA-256 differs from the pinned digest."
    fi
    mkdir -p shard-plan
    printf 'mode=%s\nsource_sha=%s\nrun_id=%s\nrun_attempt=%s\nrequested_key=%s\nmatched_key=%s\ncache_hit=%s\nsha256=%s\n' \
        "$TIMING_HISTORY" "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" \
        "$TIMING_CACHE_KEY" "$TIMING_CACHE_MATCHED_KEY" "$TIMING_CACHE_HIT" "$digest" \
        > shard-plan/timing-source.txt
}

case "${1:-}" in
    request) request_cache ;;
    select) select_snapshot ;;
    *) fail "Usage: ci_timing_snapshot.sh {request|select}" ;;
esac
