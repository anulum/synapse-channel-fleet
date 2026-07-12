#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — three-phase signed source/mirror audit-equality ceremony
# Environment overrides: SYNAPSE_FLEET_BIN and PYTHON_BIN.

set -euo pipefail
umask 077

usage() {
    cat <<'EOF'
Usage:
  audit_equality.sh source --db PATH --source-id ID --signing-key FILE --out FILE
      [--db-key-file PATH] [--fleet-bin COMMAND] [--python-bin COMMAND]

  audit_equality.sh mirror --source-receipt FILE --source-key FILE
      --state-dir DIR --peer ID --signing-key FILE --out FILE
      [--fleet-bin COMMAND] [--python-bin COMMAND]

  audit_equality.sh offline --source-receipt FILE --mirror-receipt FILE
      --source-key FILE --mirror-key FILE --out FILE
      [--fleet-bin COMMAND] [--python-bin COMMAND]

Generate one distinct receipt key on each machine with `synapse merkle keygen`.
The source phase signs the Core RFC 6962 root derived from the hub database.
Transfer that receipt and its public key to the mirror host. Stop the Fleet
writer for a maintenance window, then run the mirror phase; it verifies the
source signature before signing the equal prefix, without copying a hub database
or credential. Transfer both receipts and both public `.pub` keys to the offline
verifier. Private keys never leave their host.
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

require_command() {
    local command_name="$1"
    if [[ "$command_name" == */* ]]; then
        [[ -x "$command_name" ]] || die "command is not executable: $command_name"
        return
    fi
    command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
}

prepare_output() {
    local target="$1"
    local parent
    parent="$(dirname -- "$target")"
    [[ -d "$parent" ]] || die "output directory does not exist: $parent"
    [[ ! -L "$target" ]] || die "refusing symlink output: $target"
    [[ ! -e "$target" || -f "$target" ]] || die "output must be absent or a regular file: $target"
}

capture_json() {
    local target="$1"
    local python_bin="$2"
    local keep_failure="$3"
    shift 3
    local parent base temporary status
    parent="$(dirname -- "$target")"
    base="$(basename -- "$target")"
    temporary="$(mktemp "${parent}/.${base}.XXXXXX")"
    if "$@" >"$temporary"; then
        status=0
    else
        status=$?
    fi
    if [[ -s "$temporary" ]] && "$python_bin" - "$temporary" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
if not isinstance(payload, dict):
    raise SystemExit("verdict must be a JSON object")
PY
    then
        if [[ "$status" -eq 0 || "$keep_failure" == "true" ]]; then
            if chmod 0600 "$temporary" && mv -f -- "$temporary" "$target"; then
                return "$status"
            fi
            rm -f -- "$temporary"
            return 2
        fi
    elif [[ "$status" -eq 0 ]]; then
        status=2
    fi
    rm -f -- "$temporary"
    return "$status"
}

json_field() {
    local python_bin="$1"
    local path="$2"
    local field_path="$3"
    "$python_bin" - "$path" "$field_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
value = payload
for field in sys.argv[2].split("."):
    value = value.get(field) if isinstance(value, dict) else None
if sys.argv[2].endswith(".root") or sys.argv[2] == "root":
    if not isinstance(value, str) or len(value) != 64:
        raise SystemExit("receipt root must be a 64-character string")
    int(value, 16)
elif sys.argv[2].endswith(".last_seq"):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SystemExit("receipt last_seq must be a non-negative integer")
elif sys.argv[2] == "status" and value != "verified":
    raise SystemExit("offline verdict status must be verified")
print(value)
PY
}

source_phase() {
    local db="" source_id="" signing_key="" out="" db_key_file=""
    local fleet_bin="${SYNAPSE_FLEET_BIN:-synapse-fleet}"
    local python_bin="${PYTHON_BIN:-python3}"
    while (($#)); do
        case "$1" in
            --db | --source-id | --signing-key | --out | --db-key-file | --fleet-bin | --python-bin)
                require_value "$1" "${2:-}"
                case "$1" in
                    --db) db="$2" ;;
                    --source-id) source_id="$2" ;;
                    --signing-key) signing_key="$2" ;;
                    --out) out="$2" ;;
                    --db-key-file) db_key_file="$2" ;;
                    --fleet-bin) fleet_bin="$2" ;;
                    --python-bin) python_bin="$2" ;;
                esac
                shift 2
                ;;
            --help) usage; return 0 ;;
            *) die "unknown source option: $1" ;;
        esac
    done
    [[ -f "$db" ]] || die "source database is not a regular file: $db"
    [[ -n "$source_id" ]] || die "source phase requires --source-id"
    [[ -f "$signing_key" ]] || die "source signing key is not a regular file"
    [[ -n "$out" ]] || die "source phase requires --out"
    [[ -z "$db_key_file" || -f "$db_key_file" ]] || die "database key file is missing"
    require_command "$fleet_bin"
    require_command "$python_bin"
    prepare_output "$out"

    local -a command=(
        "$fleet_bin" journal source-merkle --db "$db" --source-id "$source_id"
        --signing-key "$signing_key" --json
    )
    [[ -z "$db_key_file" ]] || command+=(--db-key-file "$db_key_file")
    capture_json "$out" "$python_bin" false "${command[@]}"
    local root
    root="$(json_field "$python_bin" "$out" verification.merkle.root)"
    printf 'signed source receipt: %s root=%s\n' "$out" "$root"
}

mirror_phase() {
    local source_receipt="" source_key="" state_dir="" peer="" signing_key="" out=""
    local fleet_bin="${SYNAPSE_FLEET_BIN:-synapse-fleet}"
    local python_bin="${PYTHON_BIN:-python3}"
    while (($#)); do
        case "$1" in
            --source-receipt | --source-key | --state-dir | --peer | --signing-key | --out | --fleet-bin | --python-bin)
                require_value "$1" "${2:-}"
                case "$1" in
                    --source-receipt) source_receipt="$2" ;;
                    --source-key) source_key="$2" ;;
                    --state-dir) state_dir="$2" ;;
                    --peer) peer="$2" ;;
                    --signing-key) signing_key="$2" ;;
                    --out) out="$2" ;;
                    --fleet-bin) fleet_bin="$2" ;;
                    --python-bin) python_bin="$2" ;;
                esac
                shift 2
                ;;
            --help) usage; return 0 ;;
            *) die "unknown mirror option: $1" ;;
        esac
    done
    [[ -f "$source_receipt" ]] || die "source receipt is missing: $source_receipt"
    [[ -f "$source_key" ]] || die "source public key is missing: $source_key"
    [[ -d "$state_dir" ]] || die "mirror state directory is missing: $state_dir"
    [[ -n "$peer" ]] || die "mirror phase requires --peer"
    [[ -f "$signing_key" ]] || die "mirror signing key is not a regular file"
    [[ -n "$out" ]] || die "mirror phase requires --out"
    require_command "$fleet_bin"
    require_command "$python_bin"
    prepare_output "$out"

    local status computed
    local -a command=(
        "$fleet_bin" journal merkle --state-dir "$state_dir" --peer "$peer"
        --source-receipt "$source_receipt" --source-key "$source_key"
        --signing-key "$signing_key" --json
    )
    if capture_json "$out" "$python_bin" true "${command[@]}"; then
        status=0
    else
        status=$?
    fi
    if [[ "$status" -ne 0 ]]; then
        printf 'mirror equality refused; inspect stderr and %s when present\n' "$out" >&2
        return "$status"
    fi
    computed="$(json_field "$python_bin" "$out" verification.merkle.root)"
    printf 'signed mirror receipt: peer=%s root=%s receipt=%s\n' "$peer" "$computed" "$out"
}

offline_phase() {
    local source_receipt="" mirror_receipt="" source_key="" mirror_key="" out=""
    local fleet_bin="${SYNAPSE_FLEET_BIN:-synapse-fleet}"
    local python_bin="${PYTHON_BIN:-python3}"
    while (($#)); do
        case "$1" in
            --source-receipt | --mirror-receipt | --source-key | --mirror-key | --out | --fleet-bin | --python-bin)
                require_value "$1" "${2:-}"
                case "$1" in
                    --source-receipt) source_receipt="$2" ;;
                    --mirror-receipt) mirror_receipt="$2" ;;
                    --source-key) source_key="$2" ;;
                    --mirror-key) mirror_key="$2" ;;
                    --out) out="$2" ;;
                    --fleet-bin) fleet_bin="$2" ;;
                    --python-bin) python_bin="$2" ;;
                esac
                shift 2
                ;;
            --help) usage; return 0 ;;
            *) die "unknown offline option: $1" ;;
        esac
    done
    [[ -f "$source_receipt" ]] || die "source receipt is missing: $source_receipt"
    [[ -f "$mirror_receipt" ]] || die "mirror receipt is missing: $mirror_receipt"
    [[ -f "$source_key" ]] || die "source public key is missing: $source_key"
    [[ -f "$mirror_key" ]] || die "mirror public key is missing: $mirror_key"
    [[ -n "$out" ]] || die "offline phase requires --out"
    require_command "$fleet_bin"
    require_command "$python_bin"
    prepare_output "$out"

    local -a command=(
        "$fleet_bin" journal audit-equality
        --source-receipt "$source_receipt" --mirror-receipt "$mirror_receipt"
        --source-key "$source_key" --mirror-key "$mirror_key" --json
    )
    capture_json "$out" "$python_bin" false "${command[@]}"
    local status root
    status="$(json_field "$python_bin" "$out" status)"
    root="$(json_field "$python_bin" "$out" root)"
    printf 'offline equality %s: root=%s verdict=%s\n' "$status" "$root" "$out"
}

main() {
    local phase="${1:-}"
    case "$phase" in
        source) shift; source_phase "$@" ;;
        mirror) shift; mirror_phase "$@" ;;
        offline) shift; offline_phase "$@" ;;
        --help | -h | "") usage ;;
        *) die "unknown phase: $phase" ;;
    esac
}

main "$@"
