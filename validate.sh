#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

set -uo pipefail

# CI installs the development package and links with -llzma. Some supported
# hosts provide only the versioned runtime library; rust-lld accepts its absolute
# path and still resolves libunwind-ptrace's transitive xz symbols.
LZMA_LINK_TARGET=-llzma
if [[ $(cc -print-file-name=liblzma.so 2>/dev/null) == liblzma.so ]] &&
    command -v ldconfig >/dev/null 2>&1; then
    lzma_runtime=$(ldconfig -p 2>/dev/null |
        awk '$1 ~ /^liblzma[.]so[.][0-9]+$/ { print $NF; exit }')
    if [[ -n $lzma_runtime && -e $lzma_runtime ]]; then
        LZMA_LINK_TARGET=$lzma_runtime
    fi
fi
readonly LZMA_LINK_TARGET
unset lzma_runtime

export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-D warnings -C link-arg=$LZMA_LINK_TARGET"
export RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings"

# Counted-runner timeout/retry policy (scripts/libtest-counts.rs): per-test
# CPU cap is primary, wall backstop is min(8x CPU, 600s), and failed tests
# get at most two counted blanket retries, each pass reported as FLAKY.
export REVERIE_TEST_CPU_SECONDS="${REVERIE_TEST_CPU_SECONDS:-120}"
export REVERIE_TEST_RETRIES="${REVERIE_TEST_RETRIES:-2}"

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly ROOT_DIR
cd "$ROOT_DIR" || exit 1

# Stable feature set (all workspace features except the nightly-only ones).
# shellcheck source=scripts/stable-features.sh
source "$ROOT_DIR/scripts/stable-features.sh"

# Find the dev-hermit wrapper without making it a prerequisite. A canonical
# nested slot is three directories below the parent; bounding the walk keeps a
# standalone Reverie checkout independent of unrelated ancestors.
find_dev_hermit_parent() {
    local candidate=$ROOT_DIR
    local reverie_path

    for _ in 0 1 2 3; do
        if [[ -f $candidate/.gitmodules ]]; then
            reverie_path=$(git -C "$candidate" config -f .gitmodules \
                --get submodule.reverie.path 2>/dev/null || true)
            if [[ $reverie_path == reverie ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
        [[ $candidate != / ]] || break
        candidate=$(dirname -- "$candidate")
    done
    return 1
}

validation_slot_name() {
    local parent=$1
    local relative

    if [[ -z $parent ]]; then
        printf 'standalone\n'
        return
    fi
    relative=${ROOT_DIR#"$parent"/}
    case "$relative" in
        reverie) printf 'primary\n' ;;
        worktrees/*/reverie)
            relative=${relative#worktrees/}
            printf '%s\n' "${relative%%/*}"
            ;;
        *) printf 'standalone\n' ;;
    esac
}

# The landing branch is the branch reviewed Reverie changes land on; the GitHub
# default branch names it. REVERIE_LANDING_BRANCH from the environment wins
# when set; otherwise the tracked ci/landing-branches.env names it. A missing
# or malformed setting refuses instead of guessing a branch.
landing_branch() {
    local file=$ROOT_DIR/ci/landing-branches.env
    local branch=

    if [[ -v REVERIE_LANDING_BRANCH ]]; then
        branch=$REVERIE_LANDING_BRANCH
    elif [[ -r $file ]]; then
        branch=$(sed -n 's/^REVERIE_LANDING_BRANCH=//p' "$file")
    fi
    if [[ -z $branch ]] || ! git check-ref-format "refs/heads/$branch"; then
        printf 'validate.sh: no valid REVERIE_LANDING_BRANCH in the environment or in %s\n' \
            "$file" >&2
        return 1
    fi
    printf '%s\n' "$branch"
}

LABEL_PR=1
[[ ${VALIDATE_LABEL_PR:-1} == 0 ]] && LABEL_PR=0
PR_NUMBER=${PR_NUMBER:-}
SELF_TEST_GATE_COUNTS=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --label-pr) LABEL_PR=1; shift ;;
        --no-label-pr) LABEL_PR=0; shift ;;
        --self-test-gate-counts) SELF_TEST_GATE_COUNTS=1; shift ;;
        -h|--help)
            echo "Usage: ./validate.sh [--label-pr|--no-label-pr] [--self-test-gate-counts]"
            echo "A green exact-head run writes a receipt; the optional PR label is derived cache."
            echo "Gates run as a dagrun DAG (ci/dag/validate.json) when a dagrun binary"
            echo "resolves; otherwise serially. REVERIE_VALIDATE_DAG=0 forces the serial path."
            echo "  -h, --help                 Show this help"
            echo "  --self-test-gate-counts    Exercise structured test-count evidence without validation"
            exit 0
            ;;
        *)
            echo "validate.sh: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

VALIDATION_LANDING_BRANCH=$(landing_branch) || exit 2
readonly VALIDATION_LANDING_BRANCH

LOG_FILE=${VALIDATE_LOG_FILE:-}
if [[ -z $LOG_FILE ]]; then
    LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/reverie-validate.XXXXXX.log")"
fi
readonly LOG_FILE
printf "Reverie validation\nRoot: %s\n\n" "$ROOT_DIR" >"$LOG_FILE"

checks=0
failures=0
declare -a ledger_gate_names=()
declare -a ledger_gate_statuses=()
declare -a ledger_gate_durations=()
declare -a ledger_gate_executed_tests=()
declare -a ledger_gate_passed_tests=()
declare -a ledger_gate_filtered_tests=()

VALIDATION_STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
VALIDATION_STARTED_EPOCH=$(date +%s)
VALIDATION_HOST=$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf unknown)
DEV_HERMIT_PARENT=$(find_dev_hermit_parent || true)
VALIDATION_SLOT=$(validation_slot_name "$DEV_HERMIT_PARENT")
if [[ -n $DEV_HERMIT_PARENT ]]; then
    VALIDATION_LEDGER_TOOL="$DEV_HERMIT_PARENT/ci-hub/ledger/validate_rows.py"
else
    VALIDATION_LEDGER_TOOL="${HOME:?HOME is required}/work/dev-hermit/ci-hub/ledger/validate_rows.py"
fi
VALIDATION_COMMIT=$(git rev-parse HEAD 2>/dev/null || printf unknown)
VALIDATION_GIT_DEPTH=$(git rev-list --count HEAD 2>/dev/null || printf 0)
VALIDATION_GIT_AHEAD=0
VALIDATION_GIT_BEHIND=0
VALIDATION_LANDING_REF=refs/remotes/origin/$VALIDATION_LANDING_BRANCH
if git rev-parse --verify --quiet "$VALIDATION_LANDING_REF" >/dev/null; then
    read -r VALIDATION_GIT_BEHIND VALIDATION_GIT_AHEAD < <(
        git rev-list --left-right --count "$VALIDATION_LANDING_REF...HEAD" 2>/dev/null ||
            printf '0 0\n'
    )
fi
if [[ -n $(git status --porcelain 2>/dev/null || printf '') ]]; then
    VALIDATION_TREE_DIRTY=1
else
    VALIDATION_TREE_DIRTY=0
fi
if [[ $VALIDATION_COMMIT != unknown ]] && ((VALIDATION_TREE_DIRTY == 0)); then
    VALIDATION_COMMIT_ANCHORED=1
else
    VALIDATION_COMMIT_ANCHORED=0
fi
# Cargo 1.100 replaced the shared deps/ with a directory per unit under
# build/, so either one's presence means an earlier build wrote here.
if [[ -d $ROOT_DIR/target/debug/deps || -d $ROOT_DIR/target/debug/build ]]; then
    VALIDATION_CACHE_STATE=warm
else
    VALIDATION_CACHE_STATE=cold
fi
VALIDATION_CPU_TIMES_FILE=$(mktemp "${TMPDIR:-/tmp}/reverie-validate-cpu.XXXXXX")
readonly VALIDATION_STARTED_AT VALIDATION_STARTED_EPOCH VALIDATION_HOST
readonly DEV_HERMIT_PARENT VALIDATION_SLOT VALIDATION_LEDGER_TOOL
readonly VALIDATION_COMMIT VALIDATION_GIT_DEPTH VALIDATION_GIT_AHEAD
readonly VALIDATION_GIT_BEHIND VALIDATION_TREE_DIRTY VALIDATION_COMMIT_ANCHORED
readonly VALIDATION_CACHE_STATE VALIDATION_CPU_TIMES_FILE VALIDATION_LANDING_REF
VALIDATION_TEST_COUNTS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/reverie-test-counts.XXXXXX")
readonly VALIDATION_TEST_COUNTS_DIR
readonly LIBTEST_COUNTS_TOOL="$ROOT_DIR/scripts/libtest-counts.rs"
readonly MAX_LEDGER_TEST_COUNT=9223372036854775807

record_ledger_gate() {
    ledger_gate_names+=("$1")
    ledger_gate_statuses+=("$2")
    ledger_gate_durations+=("$3")
    ledger_gate_executed_tests+=("$4")
    ledger_gate_passed_tests+=("$5")
    ledger_gate_filtered_tests+=("$6")
}

json_quote() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}
    value=${value//$'\r'/\\r}
    value=${value//$'\t'/\\t}
    printf '"%s"' "$value"
}

ledger_gates_json() {
    local gates_json='[' gate_result i
    for i in "${!ledger_gate_names[@]}"; do
        ((i == 0)) || gates_json+=','
        if ((ledger_gate_statuses[i] == 0)); then
            gate_result=pass
        else
            gate_result=fail
        fi
        gates_json+="{\"name\":$(json_quote "${ledger_gate_names[i]}"),"
        gates_json+="\"result\":\"$gate_result\","
        gates_json+="\"exit_code\":${ledger_gate_statuses[i]},"
        gates_json+="\"real_seconds\":${ledger_gate_durations[i]}"
        if [[ ${ledger_gate_executed_tests[i]} != null ]]; then
            gates_json+=",\"executed_tests\":${ledger_gate_executed_tests[i]}"
            gates_json+=",\"passed_tests\":${ledger_gate_passed_tests[i]}"
            gates_json+=",\"filtered_tests\":${ledger_gate_filtered_tests[i]}"
        fi
        gates_json+='}'
    done
    gates_json+=']'
    printf '%s\n' "$gates_json"
}

append_validation_ledger() {
    local exit_status=$1
    local wall_seconds=$2 cpu_user=$3 cpu_sys=$4
    local finished_at result gates_json line
    local commit_anchored_json tree_dirty_json
    local executed_tests passed_tests filtered_tests

    read -r executed_tests passed_tests filtered_tests < <(aggregate_test_counts)

    finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if ((exit_status == 0 && failures == 0)) &&
        [[ $executed_tests != null && $passed_tests != null ]] &&
        ((executed_tests > 0 && passed_tests == executed_tests)); then
        result=pass
    else
        result=fail
    fi

    gates_json=$(ledger_gates_json)

    if ((VALIDATION_COMMIT_ANCHORED == 1)); then commit_anchored_json=true; else commit_anchored_json=false; fi
    if ((VALIDATION_TREE_DIRTY == 1)); then tree_dirty_json=true; else tree_dirty_json=false; fi

    # `producer` names the writer that emitted this row, so receipt provenance is
    # a recorded fact rather than forensics inferred from `repo`/`cwd`. The slug
    # is repo-qualified because both hermit and reverie ship a `validate.sh` and
    # a bare name could not distinguish them. It must stay registered in the
    # parent's qualifying-receipt `producer.known` list; an unregistered value is
    # REFUSED once `applies_from_finished_at` is set, which is exactly the drift
    # this field exists to make visible.
    line="{\"schema_version\":4,\"producer\":\"reverie-validate-sh\",\"repo\":\"reverie\","
    line+="\"started_at\":$(json_quote "$VALIDATION_STARTED_AT"),"
    line+="\"finished_at\":$(json_quote "$finished_at"),\"host\":$(json_quote "$VALIDATION_HOST"),"
    line+="\"slot\":$(json_quote "$VALIDATION_SLOT"),\"cwd\":$(json_quote "$ROOT_DIR"),"
    line+="\"profile\":\"full\",\"selection_mode\":\"full\",\"full_coverage\":true,"
    line+="\"cache_state\":$(json_quote "$VALIDATION_CACHE_STATE"),"
    line+="\"commit\":$(json_quote "$VALIDATION_COMMIT"),\"git_depth\":$VALIDATION_GIT_DEPTH,"
    line+="\"git_ahead\":$VALIDATION_GIT_AHEAD,\"git_behind\":$VALIDATION_GIT_BEHIND,"
    line+="\"commit_anchored\":$commit_anchored_json,\"tree_dirty\":$tree_dirty_json,"
    line+="\"result\":\"$result\",\"exit_code\":$exit_status,"
    line+="\"executed_tests\":$executed_tests,\"passed_tests\":$passed_tests,"
    line+="\"filtered_tests\":$filtered_tests,"
    line+="\"checks\":$checks,\"failures\":$failures,"
    line+="\"real_seconds\":$wall_seconds,\"user_seconds\":$cpu_user,\"sys_seconds\":$cpu_sys,"
    line+="\"log_file\":$(json_quote "$LOG_FILE"),\"gates\":$gates_json}"

    if [[ ! -r $VALIDATION_LEDGER_TOOL ]]; then
        printf 'WARN: canonical validation ledger writer is unavailable at %s\n' \
            "$VALIDATION_LEDGER_TOOL" >&2
    elif ! printf '%s\n' "$line" | python3 "$VALIDATION_LEDGER_TOOL" record >/dev/null; then
        printf 'WARN: canonical validation ledger writer refused the row\n' >&2
    fi
}

cleanup() {
    local exit_status=$?
    local finished_epoch validation_wall validation_user=0 validation_sys=0

    trap - EXIT
    finished_epoch=$(date +%s)
    validation_wall=$((finished_epoch - VALIDATION_STARTED_EPOCH))
    if times >"$VALIDATION_CPU_TIMES_FILE" 2>/dev/null; then
        read -r validation_user validation_sys < <(
            awk '
                function seconds(value, parts) {
                    split(value, parts, "m")
                    sub(/s$/, "", parts[2])
                    return parts[1] * 60 + parts[2]
                }
                NR == 1 { user += seconds($1); sys += seconds($2) }
                NR == 2 { user += seconds($1); sys += seconds($2) }
                END { printf "%.3f %.3f\n", user, sys }
            ' "$VALIDATION_CPU_TIMES_FILE"
        )
    fi
    append_validation_ledger "$exit_status" \
        "$validation_wall" "$validation_user" "$validation_sys"
    rm -f "$VALIDATION_CPU_TIMES_FILE"
    rm -r -- "$VALIDATION_TEST_COUNTS_DIR"
    exit "$exit_status"
}

interrupted() {
    trap - INT TERM
    printf 'Validation interrupted (log: %s)\n' "$LOG_FILE" >&2
    exit 130
}

is_supported_test_count() {
    local value=$1
    [[ $value =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    if ((${#value} < ${#MAX_LEDGER_TEST_COUNT})); then
        return 0
    fi
    if ((${#value} > ${#MAX_LEDGER_TEST_COUNT})); then
        return 1
    fi
    ((value >= 0))
}

checked_add_test_count() {
    local left=$1 right=$2
    ((right <= MAX_LEDGER_TEST_COUNT - left)) || return 1
    printf '%s\n' "$((left + right))"
}

run_check_impl() {
    local name=$1 counts_file=$2
    shift 2
    local started=$SECONDS
    local counts counts_extra gate_executed=null gate_passed=null gate_filtered=null
    checks=$((checks + 1))

    {
        printf "== %s ==\nCommand:" "$name"
        printf " %q" "$@"
        printf "\n"
    } >>"$LOG_FILE"
    local status=0
    if "$@" >>"$LOG_FILE" 2>&1; then
        :
    else
        status=$?
    fi
    if [[ -n $counts_file ]]; then
        if counts=$("$LIBTEST_COUNTS_TOOL" read "$counts_file" 2>>"$LOG_FILE") &&
            read -r gate_executed gate_passed gate_filtered counts_extra <<<"$counts" &&
            [[ -z $counts_extra ]] &&
            is_supported_test_count "$gate_executed" &&
            is_supported_test_count "$gate_passed" &&
            is_supported_test_count "$gate_filtered"; then
            if ((status == 0 && gate_passed != gate_executed)); then
                printf 'count evidence refused: passing gate recorded %s passed of %s executed tests; rerun the counted test command\n' \
                    "$gate_passed" "$gate_executed" >>"$LOG_FILE"
                status=2
            fi
        else
            gate_executed=null
            gate_passed=null
            gate_filtered=null
            if ((status == 0)); then
                status=2
            fi
        fi
    fi
    if ((status == 0)); then
        printf "PASS: %s (%ss)\n" "$name" "$((SECONDS - started))"
    else
        failures=$((failures + 1))
        printf "FAIL: %s (exit %s; %ss; log: %s)\n" \
            "$name" "$status" "$((SECONDS - started))" "$LOG_FILE" >&2
    fi
    record_ledger_gate \
        "$name" "$status" "$((SECONDS - started))" \
        "$gate_executed" "$gate_passed" "$gate_filtered"
}

aggregate_test_counts() {
    local executed=0 passed=0 filtered=0 i next
    for i in "${!ledger_gate_names[@]}"; do
        case "${ledger_gate_names[i]}" in
            "Test regular workspace cases"|"Tests: "*|"Documentation tests")
                if [[ ${ledger_gate_executed_tests[i]} == null ||
                    ${ledger_gate_passed_tests[i]} == null ||
                    ${ledger_gate_filtered_tests[i]} == null ]]; then
                    printf 'null null null\n'
                    return
                fi
                if ! is_supported_test_count "${ledger_gate_executed_tests[i]}" ||
                    ! is_supported_test_count "${ledger_gate_passed_tests[i]}" ||
                    ! is_supported_test_count "${ledger_gate_filtered_tests[i]}"; then
                    printf 'test-count aggregation refused: gate %s has a count outside the nonnegative signed-64-bit range\n' \
                        "${ledger_gate_names[i]}" >>"$LOG_FILE"
                    printf 'null null null\n'
                    return
                fi
                if ! next=$(checked_add_test_count \
                    "$executed" "${ledger_gate_executed_tests[i]}"); then
                    printf 'test-count aggregation refused: executed_tests sum exceeds the signed-64-bit range\n' \
                        >>"$LOG_FILE"
                    printf 'null null null\n'
                    return
                fi
                executed=$next
                if ! next=$(checked_add_test_count \
                    "$passed" "${ledger_gate_passed_tests[i]}"); then
                    printf 'test-count aggregation refused: passed_tests sum exceeds the signed-64-bit range\n' \
                        >>"$LOG_FILE"
                    printf 'null null null\n'
                    return
                fi
                passed=$next
                if ! next=$(checked_add_test_count \
                    "$filtered" "${ledger_gate_filtered_tests[i]}"); then
                    printf 'test-count aggregation refused: filtered_tests sum exceeds the signed-64-bit range\n' \
                        >>"$LOG_FILE"
                    printf 'null null null\n'
                    return
                fi
                filtered=$next
                ;;
        esac
    done
    printf '%s %s %s\n' "$executed" "$passed" "$filtered"
}

aggregate_test_counts_are_passing() {
    local counts executed passed filtered extra
    counts=$(aggregate_test_counts)
    read -r executed passed filtered extra <<<"$counts"
    [[ -z $extra ]] || return 1
    is_supported_test_count "$executed" || return 1
    is_supported_test_count "$passed" || return 1
    is_supported_test_count "$filtered" || return 1
    ((executed > 0 && passed == executed))
}

run_check() {
    local name=$1
    shift
    run_check_impl "$name" "" "$@"
}

run_test_check() {
    local name=$1
    shift
    local counts_file="$VALIDATION_TEST_COUNTS_DIR/${#ledger_gate_names[@]}.json"
    run_check_impl "$name" "$counts_file" \
        "$LIBTEST_COUNTS_TOOL" run "$counts_file" -- "$@"
}

run_harness_free_check() {
    local name=$1
    shift
    local counts_file="$VALIDATION_TEST_COUNTS_DIR/${#ledger_gate_names[@]}.json"
    run_check_impl "$name" "$counts_file" \
        "$LIBTEST_COUNTS_TOOL" run-harness-free "$counts_file" -- "$@"
}

if ((SELF_TEST_GATE_COUNTS == 1)); then
    set -e
    reset_self_test_gates() {
        ledger_gate_names=()
        ledger_gate_statuses=()
        ledger_gate_durations=()
        ledger_gate_executed_tests=()
        ledger_gate_passed_tests=()
        ledger_gate_filtered_tests=()
    }
    expect_count_refusal() {
        local counts_file=$1
        reset_self_test_gates
        run_check_impl "Test regular workspace cases" "$counts_file" true
        [[ ${ledger_gate_statuses[0]} == 2 ]]
        [[ ${ledger_gate_executed_tests[0]} == null ]]
        [[ ${ledger_gate_passed_tests[0]} == null ]]
        [[ ${ledger_gate_filtered_tests[0]} == null ]]
        local record
        record=$(ledger_gates_json)
        [[ $record != *'"executed_tests"'* ]]
        [[ $record != *'"passed_tests"'* ]]
        [[ $record != *'"filtered_tests"'* ]]
        if aggregate_test_counts_are_passing; then
            printf 'self-test accepted refused count evidence from %s\n' "$counts_file" >&2
            exit 1
        fi
        grep -Fq 'rerun the counted test command' "$LOG_FILE"
    }
    expect_aggregate_refusal() {
        local aggregate executed passed filtered
        aggregate=$(aggregate_test_counts)
        read -r executed passed filtered <<<"$aggregate"
        [[ $executed == null && $passed == null && $filtered == null ]]
        if aggregate_test_counts_are_passing; then
            printf 'self-test accepted overflowing aggregate test counts\n' >&2
            exit 1
        fi
    }

    fixed_output='test result: ok. 999 passed; 0 failed; 0 ignored; 0 measured; 999 filtered out;'
    first_counts="$VALIDATION_TEST_COUNTS_DIR/first.json"
    second_counts="$VALIDATION_TEST_COUNTS_DIR/second.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":2,"filtered_tests":3}' \
        >"$first_counts"
    printf '%s\n' "$fixed_output" >>"$LOG_FILE"
    run_check_impl "Test regular workspace cases" "$first_counts" true
    [[ ${ledger_gate_executed_tests[0]} == 2 ]]
    [[ ${ledger_gate_passed_tests[0]} == 2 ]]
    [[ ${ledger_gate_filtered_tests[0]} == 3 ]]
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":5,"passed_tests":5,"filtered_tests":1}' \
        >"$second_counts"
    printf '%s\n' "$fixed_output" >>"$LOG_FILE"
    run_check_impl "Documentation tests" "$second_counts" true
    [[ ${ledger_gate_executed_tests[1]} == 5 ]]
    [[ ${ledger_gate_passed_tests[1]} == 5 ]]
    [[ ${ledger_gate_filtered_tests[1]} == 1 ]]
    positive_record=$(ledger_gates_json)
    [[ $positive_record == *'"executed_tests":2,"passed_tests":2,"filtered_tests":3'* ]]
    [[ $positive_record == *'"executed_tests":5,"passed_tests":5,"filtered_tests":1'* ]]
    read -r total_executed total_passed total_filtered < <(aggregate_test_counts)
    [[ $total_executed == 7 && $total_passed == 7 && $total_filtered == 4 ]]
    aggregate_test_counts_are_passing

    mixed_fixture="$VALIDATION_TEST_COUNTS_DIR/mixed-fixture"
    mixed_counts="$VALIDATION_TEST_COUNTS_DIR/mixed.json"
    mkdir -p "$mixed_fixture/fails-first/src" "$mixed_fixture/passes-second/src"
    printf '%s\n' \
        '[workspace]' \
        'members = ["fails-first", "passes-second"]' \
        'resolver = "2"' >"$mixed_fixture/Cargo.toml"
    printf '%s\n' \
        '[package]' \
        'name = "aaa-libtest-counts-fails"' \
        'version = "0.0.0"' \
        'edition = "2021"' >"$mixed_fixture/fails-first/Cargo.toml"
    printf '%s\n' \
        '#[cfg(test)]' \
        'mod tests {' \
        '    #[test]' \
        '    fn fails() {' \
        '        panic!("intentional count-fixture failure");' \
        '    }' \
        '}' >"$mixed_fixture/fails-first/src/lib.rs"
    printf '%s\n' \
        '[package]' \
        'name = "zzz-libtest-counts-passes"' \
        'version = "0.0.0"' \
        'edition = "2021"' >"$mixed_fixture/passes-second/Cargo.toml"
    printf '%s\n' \
        '#[cfg(test)]' \
        'mod tests {' \
        '    #[test]' \
        '    fn passes() {}' \
        '}' >"$mixed_fixture/passes-second/src/lib.rs"
    reset_self_test_gates
    run_check_impl "Test regular workspace cases" "$mixed_counts" \
        "$LIBTEST_COUNTS_TOOL" run "$mixed_counts" -- \
        cargo test --workspace --manifest-path "$mixed_fixture/Cargo.toml"
    [[ ${ledger_gate_statuses[0]} == 101 ]]
    [[ ${ledger_gate_executed_tests[0]} == 2 ]]
    [[ ${ledger_gate_passed_tests[0]} == 1 ]]
    [[ ${ledger_gate_filtered_tests[0]} == 0 ]]
    mixed_record=$(ledger_gates_json)
    [[ $mixed_record == *'"result":"fail"'* ]]
    [[ $mixed_record == *'"executed_tests":2,"passed_tests":1,"filtered_tests":0'* ]]
    if aggregate_test_counts_are_passing; then
        printf 'self-test treated a failed mixed test gate as passing\n' >&2
        exit 1
    fi

    expect_count_refusal "$VALIDATION_TEST_COUNTS_DIR/missing.json"

    missing_passed="$VALIDATION_TEST_COUNTS_DIR/missing-passed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"filtered_tests":3}' \
        >"$missing_passed"
    expect_count_refusal "$missing_passed"
    grep -Fq "missing field \`passed_tests\`" "$LOG_FILE"

    typed_executed="$VALIDATION_TEST_COUNTS_DIR/typed-executed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":"2","passed_tests":2,"filtered_tests":3}' \
        >"$typed_executed"
    expect_count_refusal "$typed_executed"

    typed_filtered="$VALIDATION_TEST_COUNTS_DIR/typed-filtered.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":2,"filtered_tests":"3"}' \
        >"$typed_filtered"
    expect_count_refusal "$typed_filtered"

    null_passed="$VALIDATION_TEST_COUNTS_DIR/null-passed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":null,"filtered_tests":3}' \
        >"$null_passed"
    expect_count_refusal "$null_passed"

    typed_passed="$VALIDATION_TEST_COUNTS_DIR/typed-passed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":"2","filtered_tests":3}' \
        >"$typed_passed"
    expect_count_refusal "$typed_passed"

    negative_passed="$VALIDATION_TEST_COUNTS_DIR/negative-passed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":-1,"filtered_tests":3}' \
        >"$negative_passed"
    expect_count_refusal "$negative_passed"

    excessive_passed="$VALIDATION_TEST_COUNTS_DIR/excessive-passed.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":3,"filtered_tests":3}' \
        >"$excessive_passed"
    expect_count_refusal "$excessive_passed"
    grep -Fq 'passed_tests 3 exceeds executed_tests 2' "$LOG_FILE"

    max_u64_counts="$VALIDATION_TEST_COUNTS_DIR/max-u64.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":18446744073709551615,"passed_tests":18446744073709551615,"filtered_tests":0}' \
        >"$max_u64_counts"
    expect_count_refusal "$max_u64_counts"
    grep -Fq "exceeds the validation ledger's supported maximum" "$LOG_FILE"

    mismatch_counts="$VALIDATION_TEST_COUNTS_DIR/mismatch.json"
    printf '%s\n' \
        '{"schema_version":2,"executed_tests":2,"passed_tests":1,"filtered_tests":3}' \
        >"$mismatch_counts"
    reset_self_test_gates
    run_check_impl "Test regular workspace cases" "$mismatch_counts" true
    [[ ${ledger_gate_statuses[0]} == 2 ]]
    [[ ${ledger_gate_executed_tests[0]} == 2 ]]
    [[ ${ledger_gate_passed_tests[0]} == 1 ]]
    [[ ${ledger_gate_filtered_tests[0]} == 3 ]]
    mismatch_record=$(ledger_gates_json)
    [[ $mismatch_record == *'"result":"fail"'* ]]
    [[ $mismatch_record == *'"executed_tests":2,"passed_tests":1,"filtered_tests":3'* ]]
    if aggregate_test_counts_are_passing; then
        printf 'self-test accepted passed_tests != executed_tests for a passing command\n' >&2
        exit 1
    fi

    legacy_counts="$VALIDATION_TEST_COUNTS_DIR/legacy.json"
    printf '%s\n' \
        '{"schema_version":1,"executed_tests":2,"filtered_tests":3}' \
        >"$legacy_counts"
    expect_count_refusal "$legacy_counts"
    grep -Fq 'schema 1 has no authoritative passed_tests' "$LOG_FILE"

    duplicate_counts="$VALIDATION_TEST_COUNTS_DIR/duplicate.json"
    for duplicate_json in \
        '{"schema_version":2,"executed_tests":2,"passed_tests":1,"filtered_tests":0,"executed_tests":1}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":1,"filtered_tests":0,"executed_tests":1}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":0,"filtered_tests":0,"passed_tests":1}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":1,"filtered_tests":0,"passed_tests":1}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":1,"filtered_tests":3,"filtered_tests":0}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":1,"filtered_tests":0,"filtered_tests":0}' \
        '{"schema_version":1,"executed_tests":1,"passed_tests":1,"filtered_tests":0,"schema_version":2}' \
        '{"schema_version":2,"executed_tests":1,"passed_tests":1,"filtered_tests":0,"schema_version":2}'; do
        printf '%s\n' "$duplicate_json" >"$duplicate_counts"
        expect_count_refusal "$duplicate_counts"
    done

    reset_self_test_gates
    record_ledger_gate "Test regular workspace cases" 1 0 \
        "$MAX_LEDGER_TEST_COUNT" 0 0
    record_ledger_gate "Documentation tests" 1 0 2 0 0
    expect_aggregate_refusal
    grep -Fq 'executed_tests sum exceeds the signed-64-bit range' "$LOG_FILE"

    reset_self_test_gates
    record_ledger_gate "Test regular workspace cases" 1 0 \
        0 "$MAX_LEDGER_TEST_COUNT" 0
    record_ledger_gate "Documentation tests" 1 0 0 2 0
    expect_aggregate_refusal
    grep -Fq 'passed_tests sum exceeds the signed-64-bit range' "$LOG_FILE"

    reset_self_test_gates
    record_ledger_gate "Test regular workspace cases" 1 0 \
        0 0 "$MAX_LEDGER_TEST_COUNT"
    record_ledger_gate "Documentation tests" 1 0 0 0 2
    expect_aggregate_refusal
    grep -Fq 'filtered_tests sum exceeds the signed-64-bit range' "$LOG_FILE"

    reset_self_test_gates
    record_ledger_gate "Test regular workspace cases" 1 0 \
        18446744073709551615 18446744073709551615 0
    record_ledger_gate "Documentation tests" 1 0 2 2 0
    expect_aggregate_refusal
    grep -Fq 'outside the nonnegative signed-64-bit range' "$LOG_FILE"

    "$LIBTEST_COUNTS_TOOL" -h >/dev/null
    "$LIBTEST_COUNTS_TOOL" --help >/dev/null
    "$LIBTEST_COUNTS_TOOL" run -h >/dev/null
    "$LIBTEST_COUNTS_TOOL" run --help >/dev/null
    "$LIBTEST_COUNTS_TOOL" read -h >/dev/null
    "$LIBTEST_COUNTS_TOOL" read --help >/dev/null
    "$ROOT_DIR/validate.sh" -h >/dev/null
    "$ROOT_DIR/validate.sh" --help >/dev/null
    "$LIBTEST_COUNTS_TOOL" --self-test || exit 1
    printf 'PASS: typed executed/passed/filtered counts drive gate and aggregate records\n'
    rm -f "$VALIDATION_CPU_TIMES_FILE"
    rm -r -- "$VALIDATION_TEST_COUNTS_DIR"
    exit 0
fi

trap cleanup EXIT
trap interrupted INT TERM

readonly LOCALLY_VALIDATED_LABEL=locally-validated

apply_locally_validated_label() {
    local pr=$PR_NUMBER
    local pr_head=""
    local local_head
    local -a gh_cmd=(gh)

    if ! command -v gh >/dev/null 2>&1; then
        echo "WARN: gh CLI not found; skipping $LOCALLY_VALIDATED_LABEL label" >&2
        return 0
    fi
    if command -v with-proxy >/dev/null 2>&1; then
        gh_cmd=(with-proxy gh)
    fi

    if [[ -z $pr ]]; then
        pr="$("${gh_cmd[@]}" pr view --json number -q .number 2>/dev/null)" || true
    fi
    if [[ -z $pr ]]; then
        echo "WARN: no PR found for this branch; skipping $LOCALLY_VALIDATED_LABEL label" >&2
        return 0
    fi
    pr_head=$("${gh_cmd[@]}" pr view "$pr" --json headRefOid -q .headRefOid \
        2>/dev/null) || true
    if [[ -z $pr_head ]]; then
        echo "WARN: could not read PR #$pr head; skipping $LOCALLY_VALIDATED_LABEL label" >&2
        return 0
    fi
    local_head=$(git rev-parse HEAD)
    if [[ $pr_head != "$local_head" ]]; then
        echo "WARN: PR #$pr advanced from $local_head to $pr_head; skipping $LOCALLY_VALIDATED_LABEL label" >&2
        return 0
    fi

    "${gh_cmd[@]}" label create "$LOCALLY_VALIDATED_LABEL" \
        --color 1d76db \
        --description "Full local validation passed for the current PR head" \
        --force >>"$LOG_FILE" 2>&1 || true

    if "${gh_cmd[@]}" pr edit "$pr" --add-label "$LOCALLY_VALIDATED_LABEL" \
        >>"$LOG_FILE" 2>&1; then
        echo "Applied $LOCALLY_VALIDATED_LABEL to PR #$pr"
    else
        echo "WARN: failed to label PR #$pr (log: $LOG_FILE)" >&2
    fi
}

readonly -a REGULAR_TEST_SKIP_ARGS=(
    --skip container::tests::bind_to_low_port
    --skip container::tests::pin_affinity_to_all_cores
    --skip tests::domainname
    --skip tests::hostname
    --skip tests::local_networking_loopback_flags
    --skip tests::local_networking_ping
    --skip tests::local_networking_there_can_be_only_one
    --skip tests::mount_and_move_tmpfs
    --skip tests::mount_bind
    --skip tests::mount_devpts_basic
    --skip tests::mount_devpts_isolated
    --skip tests::mount_proc
    --skip tests::mount_tmpfs
    --skip tests::pid_namespace
    --skip tests::port_isolation
    --skip tests::seccomp_notify
    --skip tests::uid_namespace
    # dh-hkdh0: the release-profile allocator producer and the tool_tls
    # inventory tests run with its fixture below. The remaining named
    # fixture consumers stay skipped until their broader fixture wiring is
    # re-enabled under dh-hkdh0; do not add tool_tls back to this list.
    --skip native_unpublished
    --skip explicit_getter_strace_uses_owned_generic_stack
    --skip explicit_none_reserves_owned_stack_without_runtime
    --skip fixed_collision_refuses_without_changing_sentinel
    --skip ordinary_region_is_not_adopted_by_generic_entry
    --skip repeated_none_then_active_refuses_before_second_getter
    --skip host_caller_keeps_its_96_mib_allocator
    --skip private_pointer_guard_has_exact_failure_and_fallback_outcomes
    --skip runtime_receipt_controls::production_consumer_requires_compiled_sources
    --skip standalone_private_allocator_matrix
    --skip system_roots_are_refused_before_all_three_installation_entries
    --skip standalone_fixed_arena_workload_and_literal_placement
    --skip native_mapping_boundaries_preserve_guards_break_abi_and_fork_owner
    --skip published_owner_guest_mprotect_and_munmap_preserve_real_spare_pages
    --skip compatibility_event_fd_backpressure_fails_without_hanging
    --skip compatibility_event_fd_recovers_when_delayed_reader_drains
    --skip compatibility_event_fd_rejects_guest_spoof_write
    --skip compatibility_event_fd_rejects_read_only_descriptor
    --skip compatibility_event_fd_separates_guest_stderr
    --skip compatibility_event_fd_survives_guest_close
    --skip compatibility_fork_reports_clone_only_from_parent
    --skip compatibility_raw_fork_reports_once_before_child
    --skip compatibility_tool_emits_stable_events
    --skip compatibility_tool_rejects_process_group_escape
    --skip exec_fails_closed_before_runtime_is_replaced
    --skip first_sigsys_installs_a_hook_for_later_calls
    --skip fork_child_inherits_preload_instrumentation
    --skip other_runtimes_refuse_site_patching_selector
    --skip passthrough_builtin_preserves_getpid_result
    --skip raw_vfork_and_clone3_are_refused_in_compatibility_and_strace_modes
    --skip spoof_getpid_builtin_mutates_getpid_result
    --skip strace_tool_observes_echo_syscalls
    --skip syscall_hook_preserves_displaced_self_relative_address
    --skip unsafe_clone_is_rejected_in_compatibility_and_strace_modes
    --skip active_leaf_has_returned_authenticated_bootstrap
    --skip generic_initializer_keeps_getenv_acquisition
    --skip inert_true_leaf_leaves_the_fixed_range_and_altstack_unmodified
    --skip local_leaf_root_survives_public_symbol_interposition
    --skip raw_selector_presence_overrides_getenv_provider
    --skip raw_selector_refusals_and_first_duplicate
    --skip standalone_alt_stack_disabled_receives_no_owned_stack_credit
    --skip standalone_leaf_registers_a_fixed_guarded_altstack
)

# These inputs belong to the required producer for this validation generation.
# Empty values after a failed prebuild cannot reuse an inherited/stale fixture.
REVERIE_LITEINST_PRELOAD=
REVERIE_LITEINST_TEST_RUNTIME_MANIFEST=
REVERIE_LITEINST_ALLOCATOR_GUEST=
REVERIE_LITEINST_ALLOCATOR_GUEST_MANIFEST=

build_liteinst_allocator_fixtures() {
    local parent generation
    mkdir -p "$ROOT_DIR/target/m1-validation" || return
    parent=$(mktemp -d "$ROOT_DIR/target/m1-validation/run.XXXXXXXX") || return
    generation="$parent/fixtures"
    "$ROOT_DIR/scripts/build-liteinst-test-runtime.rs" --for-ci "$generation" || return
    # The producer writes these four quoted paths only after both receipts pass.
    source "$generation/bundle/fixture.env"
}

# Bounded recipe tests require TMPDIR set, under a retained artifact
# domain, while unix-socket tests (broker/coordinator sockets, the
# gdbstub server) require socket paths under SUN_LEN (108 bytes): a
# slot path under target/ alone is ~90 bytes. Measured 2026-11-05 at
# 83cff0aa: 109 parallel failures with the long path, 21 with a short
# one. The short path must be a REAL directory, not a symlink into
# target/: exec-identity and pinned-cwd tests compare canonical paths,
# and a symlink makes TMPDIR-derived paths disagree with their
# canonical forms. One convention, aligned with musestable's repair:
# /tmp/reverie-validate-tmp. Scratch subdirectories are pid+nanos
# unique, so concurrent validations share it safely.
VALIDATE_TMPDIR_READY=
setup_validation_tmpdir() {
    [[ -n $VALIDATE_TMPDIR_READY ]] && return 0
    export TMPDIR=/tmp/reverie-validate-tmp
    mkdir -p "$TMPDIR" || return 1
    VALIDATE_TMPDIR_READY=1
}

# The nextest skip filterset is derived from the one skip list so the
# serial libtest path and the DAG nextest path can never drift apart.
derive_nextest_skip_filter() {
    local filter='' i
    for ((i = 0; i + 1 < ${#REGULAR_TEST_SKIP_ARGS[@]}; i += 2)); do
        if [[ ${REGULAR_TEST_SKIP_ARGS[i]} != --skip ]]; then
            printf 'validate.sh: REGULAR_TEST_SKIP_ARGS is not --skip pairs\n' >&2
            return 1
        fi
        filter+="not test(${REGULAR_TEST_SKIP_ARGS[i + 1]}) & "
    done
    export REVERIE_NEXTEST_SKIP_FILTER=${filter%' & '}
}

DAG_UNIVERSE_TOTAL=0
DAG_NEXTEST_NAMES=()

# Record one DAG node as a ledger gate, with the same counts refusals as
# run_check_impl: a passing counted node whose counts are missing,
# malformed, or internally inconsistent is refused (status 2).
ingest_dag_gate() {
    local name=$1 status=$2 seconds=$3 counts_file=$4 kind=${5:--} expected=${6:--}
    local counts counts_extra gate_executed=null gate_passed=null gate_filtered=null
    checks=$((checks + 1))
    printf '== %s ==\nDAG node status: %s (%ss)\n' "$name" "$status" "$seconds" >>"$LOG_FILE"
    if [[ $counts_file != - ]]; then
        local counts_path="$ROOT_DIR/$counts_file"
        if [[ $kind == nextest || $kind == harness-free ]]; then
            # One verified read carries the whole evidence: counts, the
            # skip/flaky records and the universe names. Nothing below
            # re-reads the files, and a refusal leaves the counts null.
            # Only a nextest universe joins the workspace partition: the
            # harness-free oracles are test = false, so nextest never
            # lists them and their universe is the oracles themselves.
            local evidence universe record_count
            local -a verify_args=("$kind" "$counts_path")
            [[ $expected == - ]] || verify_args+=("$expected")
            if evidence=$("$LIBTEST_COUNTS_TOOL" verify "${verify_args[@]}" 2>>"$LOG_FILE"); then
                local -a evidence_lines=()
                mapfile -t evidence_lines <<<"$evidence"
                read -r universe gate_executed gate_passed gate_filtered record_count counts_extra \
                    <<<"${evidence_lines[0]:-}"
                if [[ -n $counts_extra || ! $universe =~ ^[0-9]+$ ||
                    ! $record_count =~ ^[0-9]+$ ||
                    ${#evidence_lines[@]} -ne $((1 + record_count + universe)) ]] ||
                    ! is_supported_test_count "$gate_executed" ||
                    ! is_supported_test_count "$gate_passed" ||
                    ! is_supported_test_count "$gate_filtered"; then
                    printf 'count evidence refused: malformed verified evidence for %s\n' "$name" >>"$LOG_FILE"
                    gate_executed=null; gate_passed=null; gate_filtered=null
                    if ((status == 0)); then status=2; fi
                else
                    local i
                    for ((i = 1; i <= record_count; i++)); do
                        printf '%s\n' "${evidence_lines[i]}" >>"$LOG_FILE"
                    done
                    if [[ $kind == nextest ]]; then
                        DAG_UNIVERSE_TOTAL=$((DAG_UNIVERSE_TOTAL + universe))
                        DAG_NEXTEST_NAMES+=("${evidence_lines[@]:1+record_count}")
                    fi
                    if ((status == 0 && gate_passed != gate_executed)); then
                        printf 'count evidence refused: passing gate recorded %s passed of %s executed tests; rerun the counted test command\n' \
                            "$gate_passed" "$gate_executed" >>"$LOG_FILE"
                        status=2
                    fi
                fi
            else
                printf 'count evidence refused: %s side files for %s\n' "$kind" "$name" >>"$LOG_FILE"
                if ((status == 0)); then status=2; fi
            fi
        elif counts=$("$LIBTEST_COUNTS_TOOL" read "$counts_path" 2>>"$LOG_FILE") &&
            read -r gate_executed gate_passed gate_filtered counts_extra <<<"$counts" &&
            [[ -z $counts_extra ]] &&
            is_supported_test_count "$gate_executed" &&
            is_supported_test_count "$gate_passed" &&
            is_supported_test_count "$gate_filtered"; then
            if ((status == 0 && gate_passed != gate_executed)); then
                printf 'count evidence refused: passing gate recorded %s passed of %s executed tests; rerun the counted test command\n' \
                    "$gate_passed" "$gate_executed" >>"$LOG_FILE"
                status=2
            fi
        else
            gate_executed=null
            gate_passed=null
            gate_filtered=null
            if ((status == 0)); then
                status=2
            fi
        fi
    fi
    if ((status == 0)); then
        printf "PASS: %s (%ss)\n" "$name" "$seconds"
    else
        failures=$((failures + 1))
        printf "FAIL: %s (exit %s; %ss; log: %s)\n" \
            "$name" "$status" "$seconds" "$LOG_FILE" >&2
    fi
    record_ledger_gate \
        "$name" "$status" "$seconds" \
        "$gate_executed" "$gate_passed" "$gate_filtered"
}

run_validation_dag() {
    setup_validation_tmpdir || return 1
    derive_nextest_skip_filter || return 1
    mkdir -p "$ROOT_DIR/target/validate/perf" || return 1
    rm -f "$ROOT_DIR"/target/validate/counts-*.json \
        "$ROOT_DIR"/target/validate/counts-*.skips.txt \
        "$ROOT_DIR"/target/validate/counts-*.flaky.txt \
        "$ROOT_DIR"/target/validate/counts-*.universe \
        "$ROOT_DIR"/target/validate/counts-*.universe-names.txt \
        "$ROOT_DIR/target/validate/binaries-metadata.json" \
        "$ROOT_DIR/target/validate/list-full.json"
    printf 'Running validation DAG (ci/dag/validate.json; log: %s)\n' "$LOG_FILE"
    local dag_status=0
    if "$ROOT_DIR/ci/run-dag.sh" --perf-dir target/validate/perf >>"$LOG_FILE" 2>&1; then
        dag_status=0
    else
        dag_status=$?
    fi
    local gates_tsv
    if ! gates_tsv=$("$ROOT_DIR/scripts/dag-gates.rs" \
        --since "$VALIDATION_STARTED_AT" \
        "$ROOT_DIR/ci/dag/validate.json" "$ROOT_DIR/target/validate/perf" \
        2>>"$LOG_FILE"); then
        checks=$((checks + 1))
        failures=$((failures + 1))
        printf 'FAIL: DAG gate evidence refused (log: %s)\n' "$LOG_FILE" >&2
        record_ledger_gate "Validation DAG evidence" 2 0 null null null
        return 0
    fi
    local g_name g_status g_seconds g_counts g_kind g_expected
    while IFS=$'\t' read -r g_name g_status g_seconds g_counts g_kind g_expected; do
        [[ -n $g_name ]] || continue
        ingest_dag_gate "$g_name" "$g_status" "$g_seconds" "$g_counts" "$g_kind" "$g_expected"
    done <<<"$gates_tsv"
    # Partition invariant: the test nodes' discovery universes must sum
    # to the workspace test list produced by build.test_binaries, so a
    # new binary or package can never fall out of every node silently.
    local listed=
    if [[ -f $ROOT_DIR/target/validate/list-full.json ]]; then
        listed=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["test-count"])' \
            "$ROOT_DIR/target/validate/list-full.json" 2>>"$LOG_FILE") || listed=
    fi
    checks=$((checks + 1))
    # Exact sets, not just counts: a same-size substitution, a name two
    # nodes both claim, or a stale name each fail here by name. Names
    # keep their full qualifying identity (binary id plus test), and
    # host refusals stay accounted through the skip records above.
    local partition_diff=
    local partition_status=0
    if [[ -f $ROOT_DIR/target/validate/list-full.json ]]; then
        partition_diff=$(printf '%s
' "${DAG_NEXTEST_NAMES[@]}" | python3 -c '
import json, sys
data = json.load(open(sys.argv[1]))
workspace = set()
for binary_id, suite in data["rust-suites"].items():
    for test in suite["testcases"]:
        workspace.add(binary_id + " " + test)
if data["test-count"] != len(workspace):
    print("LIST-COUNT-MISMATCH %s %s" % (data["test-count"], len(workspace)))
covered = [line for line in sys.stdin.read().splitlines() if line]
seen = set()
for name in covered:
    if name in seen:
        print("DUPLICATED " + name)
    seen.add(name)
for name in sorted(workspace - seen):
    print("UNCOVERED " + name)
for name in sorted(seen - workspace):
    print("NOT-LISTED " + name)
' "$ROOT_DIR/target/validate/list-full.json" 2>>"$LOG_FILE") || partition_status=2
    else
        partition_status=2
    fi
    if [[ -n $listed && $listed == "$DAG_UNIVERSE_TOTAL" && -z $partition_diff && $partition_status == 0 ]]; then
        printf "PASS: Test partition coverage (%s tests)
" "$listed"
        record_ledger_gate "Test partition coverage" 0 0 null null null
    else
        failures=$((failures + 1))
        printf 'FAIL: Test partition coverage (nodes cover %s, workspace lists %s; log: %s)\n' \
            "$DAG_UNIVERSE_TOTAL" "${listed:-unknown}" "$LOG_FILE" >&2
        if [[ -n $partition_diff ]]; then
            printf '%s\n' "$partition_diff" >&2
            printf '%s\n' "$partition_diff" >>"$LOG_FILE"
        else
            printf 'FAIL: Test partition coverage could not enumerate the uncovered tests (log: %s)\n' \
                "$LOG_FILE" >&2
        fi
        record_ledger_gate "Test partition coverage" 2 0 null null null
    fi
    local flaky_total
    flaky_total=$(grep -c '^REVERIE_FLAKY:' "$LOG_FILE" || true)
    if ((flaky_total > 0)); then
        printf 'REVERIE_FLAKY_SUMMARY: %s test(s) passed only on retry\n' "$flaky_total" >>"$LOG_FILE"
        printf 'REVERIE_FLAKY_SUMMARY: %s test(s) passed only on retry\n' "$flaky_total"
    fi
    if ((dag_status != 0 && failures == 0)); then
        checks=$((checks + 1))
        failures=$((failures + 1))
        printf 'FAIL: Validation DAG runner (exit %s; log: %s)\n' "$dag_status" "$LOG_FILE" >&2
        record_ledger_gate "Validation DAG runner" "$dag_status" 0 null null null
    fi
    return 0
}

run_validation_serial() {
run_check "Cross-client skill discovery" "$ROOT_DIR/scripts/check-skill-discovery.rs"
run_check "Changelog fragments" "$ROOT_DIR/scripts/changelog.rs" check
run_check "Changelog check self-test" rust-script --test "$ROOT_DIR/scripts/changelog.rs"
run_check "E2E compare workflow pin" "$ROOT_DIR/scripts/check-e2e-compare.rs" "$ROOT_DIR"
run_check "E2E compare workflow pin self-test" "$ROOT_DIR/scripts/check-e2e-compare.rs" --self-test
run_check "Catalogue history append-only" "$ROOT_DIR/scripts/check-catalog-bindings-append-only.rs"
run_check "Stable-list exceptions" python3 -I -B "$ROOT_DIR/scripts/check-stable-exceptions.py"
run_check "Allocator fixture output directories" "$ROOT_DIR/scripts/build-liteinst-test-runtime.rs" --self-test
run_check "Build workspace" cargo build --workspace --features "$STABLE_FEATURES"
run_check "LiteInst allocator fixtures" build_liteinst_allocator_fixtures
setup_validation_tmpdir || return 1
# The counted runner accepts only a command that starts with `cargo test`, so
# the fixture paths reach the tests through the environment rather than an
# `env NAME=VALUE` prefix. They are exported for this step alone.
export REVERIE_LITEINST_PRELOAD REVERIE_LITEINST_TEST_RUNTIME_MANIFEST \
    REVERIE_LITEINST_ALLOCATOR_GUEST REVERIE_LITEINST_ALLOCATOR_GUEST_MANIFEST
run_test_check "Test regular workspace cases" cargo test --workspace --features "$STABLE_FEATURES" \
    -- --test-threads=1 "${REGULAR_TEST_SKIP_ARGS[@]}"
export -n REVERIE_LITEINST_PRELOAD REVERIE_LITEINST_TEST_RUNTIME_MANIFEST \
    REVERIE_LITEINST_ALLOCATOR_GUEST REVERIE_LITEINST_ALLOCATOR_GUEST_MANIFEST
run_test_check "Documentation tests" cargo test --workspace --doc --features "$STABLE_FEATURES"
# LiteInst's two `harness = false` oracles are `test = false` (they refuse
# libtest arguments), so "Test regular workspace cases" does not run them.
run_harness_free_check "Tests: LiteInst harness-free oracles" cargo test --workspace --features "$STABLE_FEATURES" \
    --test precontext_native --test exec_backing_cleanup
# Every backend this host has, against the ledger for its environment; a
# backend whose inputs are missing is refused by name, and a host with no
# ledger fails by name (NO LEDGER) before the build
# (reverie-examples/e2e/README.md).
run_check "Reverie-layer cross-backend e2e" "$ROOT_DIR/reverie-examples/e2e/run.sh"
run_clippy() {
    cargo clippy --workspace --all-targets --features "$STABLE_FEATURES" -- -D warnings || return $?
    # Production private-image features, without the test-only admission
    # selector that STABLE_FEATURES now carries (dh-7ryuo B1).
    cargo clippy -p reverie-inguest --all-targets --features exec-native-injection,exec-private-init,loader-private-runtime -- -D warnings
}
run_check "Clippy" run_clippy
# The Rustfmt gate lives in one script, scripts/rustfmt-gate.sh, shared
# with the DAG node and the nightly and extended workflows so the copies
# cannot drift. It runs the formatter pinned in ci/rustfmt-toolchain.toml,
# not the stable toolchain's rustfmt, and refuses (exit 2) without it.
run_check "Rustfmt" "$ROOT_DIR/scripts/rustfmt-gate.sh"
}

if [[ ${REVERIE_VALIDATE_DAG:-1} != 0 ]] &&
    "$ROOT_DIR/ci/run-dag.sh" --print-dagrun >/dev/null 2>&1; then
    run_validation_dag
else
    run_validation_serial
fi

if ((failures == 0)) && ! aggregate_test_counts_are_passing; then
    failures=$((failures + 1))
    printf 'FAIL: aggregate test-count evidence is missing, empty, or passed_tests != executed_tests (log: %s)\n' \
        "$LOG_FILE" >&2
fi

passed=$((checks - failures))
# Named host-capability refusals are libtest passes in the raw counts;
# report them separately so they are never read as passes.
named_refusals=$(grep -c '^REVERIE_SKIP:' "$LOG_FILE" || true)
if ((named_refusals > 0)); then
    read -r agg_executed agg_passed agg_filtered < <(aggregate_test_counts)
    printf "Named refusals: %s REVERIE_SKIP (refused/skipped, not passes; raw libtest passes %s of %s include them)\n" \
        "$named_refusals" "$agg_passed" "$agg_executed"
    grep '^REVERIE_SKIP:' "$LOG_FILE" | sort | uniq -c | sed 's/^/  /'
fi
if ((failures == 0)); then
    printf "Validation summary: %s passed, 0 failed (log: %s)\n" "$passed" "$LOG_FILE"
    if ((LABEL_PR == 1)); then
        apply_locally_validated_label
    fi
else
    printf "Validation summary: %s passed, %s failed (log: %s)\n" \
        "$passed" "$failures" "$LOG_FILE" >&2
fi

((failures == 0))
