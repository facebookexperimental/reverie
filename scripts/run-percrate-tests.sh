#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

# Run the workspace test suite one package at a time and write a per-package
# scorecard. This splits validate.sh's "Test regular workspace cases" gate
# per package for attribution; it is not a substitute for that gate:
# per-package feature selection loses workspace feature unification, and
# validate.sh itself builds the LiteInst fixtures and exports their
# variables into the gate (below they only pass through). A green run here
# is weaker evidence than a green validate.sh. Counts come from scripts/libtest-counts.rs
# (the same producer validate.sh trusts), never from grepping cargo's
# output: several test binaries re-invoke themselves per test, so result
# lines in the log do not sum to distinct executed tests.
#
# Usage: scripts/run-percrate-tests.sh [--results DIR] [--no-skip-list]
#                                        [--packages "a b c"]
#   --results DIR     logs, counts and scorecard.tsv (default: target/percrate)
#   --no-skip-list    run the tests validate.sh skips too. The namespace
#                     cases need mount, network, or low-port privileges,
#                     and the brk case waits for dh-9jtuf
#   --packages LIST   space-separated package subset (default: workspace)
#
# Environment: TMPDIR is set to a directory under the results dir when the
# caller did not set one (some fixture tests require a caller-owned TMPDIR).
# REVERIE_REQUIRE_KVM and the LiteInst fixture variables pass through when
# the caller sets them. Bound the run from outside with a service manager
# CPU/memory cap; each package also gets PERCRATE_TIMEOUT seconds (default
# 2400, 0 disables), but GNU timeout signals only its direct child, so an
# outer scope is what reaps a timed-out package's whole process tree.
#
# Exit status: 0 only when every package passed and its counts were read.

set -uo pipefail

STARTUP_PWD=$PWD
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2

# Stable feature set; each package gets its own entries from the list.
# shellcheck source=stable-features.sh
source "$ROOT_DIR/scripts/stable-features.sh"

RESULTS="$ROOT_DIR/target/percrate"
SKIP_LIST=1
PACKAGES=

usage() {
    cat <<'EOF'
usage: scripts/run-percrate-tests.sh [--results DIR] [--no-skip-list]
                                       [--packages "a b c"]

  --results DIR     logs, counts and scorecard.tsv (default: target/percrate)
  --no-skip-list    run the tests validate.sh skips too. The namespace
                    cases need mount, network, or low-port privileges,
                    and the brk case waits for dh-9jtuf
  --packages LIST   space-separated package subset (default: workspace)

Exit status: 0 only when every package passed and its counts were read.
EOF
}

while (($#)); do
    case $1 in
        --results)
            if (($# < 2)); then
                echo "run-percrate-tests.sh: --results needs a directory" >&2
                exit 2
            fi
            RESULTS=$2; shift 2 ;;
        --no-skip-list) SKIP_LIST=0; shift ;;
        --packages)
            if (($# < 2)); then
                echo "run-percrate-tests.sh: --packages needs a list" >&2
                exit 2
            fi
            PACKAGES=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "run-percrate-tests.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done

# The counted runner hands libtest a FIFO path derived from each counts
# file, and cargo runs each test binary from its own package directory. A
# relative $RESULTS would be resolved there and fail ENOENT, so make it
# absolute before any path under it is created or handed out.
if [[ -z $RESULTS ]]; then
    echo "run-percrate-tests.sh: --results needs a non-empty directory" >&2
    exit 2
fi
case $RESULTS in
    /*) ;;
    *) RESULTS="$STARTUP_PWD/$RESULTS" ;;
esac

# One budget value, checked once before anything runs. The test phase
# spends what the selection build didn't, so the value reaches Bash
# arithmetic, and a budget GNU timeout accepts but arithmetic doesn't
# (1.5, 90s, 08) would otherwise print an arithmetic error and leave an
# empty scorecard with status 0.
PERCRATE_TIMEOUT=${PERCRATE_TIMEOUT:-2400}
if [[ ! $PERCRATE_TIMEOUT =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "run-percrate-tests.sh: PERCRATE_TIMEOUT must be whole seconds, 0 to disable: $PERCRATE_TIMEOUT" >&2
    exit 2
fi

# The same skips as validate.sh REGULAR_TEST_SKIP_ARGS, bead and date
# included. A source test compares both lists by name, so neither one
# can drift or widen a pattern without the other showing it.
SKIP_ARGS=()
if ((SKIP_LIST)); then
    SKIP_ARGS=(
        --skip container::tests::bind_to_low_port # dh-5uk2nh 2026-07-25
        --skip container::tests::pin_affinity_to_all_cores # dh-5uk2nh 2026-07-25
        --skip tests::domainname # dh-5uk2nh 2026-07-25
        --skip tests::hostname # dh-5uk2nh 2026-07-25
        --skip tests::local_networking_loopback_flags # dh-5uk2nh 2026-07-25
        --skip tests::local_networking_ping # dh-5uk2nh 2026-07-25
        --skip tests::local_networking_there_can_be_only_one # dh-5uk2nh 2026-07-25
        --skip tests::mount_and_move_tmpfs # dh-5uk2nh 2026-07-25
        --skip tests::mount_bind # dh-5uk2nh 2026-07-25
        --skip tests::mount_devpts_basic # dh-5uk2nh 2026-07-25
        --skip tests::mount_devpts_isolated # dh-5uk2nh 2026-07-25
        --skip tests::mount_proc # dh-5uk2nh 2026-07-25
        --skip tests::mount_tmpfs # dh-5uk2nh 2026-07-25
        --skip tests::pid_namespace # dh-5uk2nh 2026-07-25
        --skip tests::port_isolation # dh-5uk2nh 2026-07-25
        --skip tests::seccomp_notify # dh-5uk2nh 2026-07-25
        --skip tests::uid_namespace # dh-5uk2nh 2026-07-25
        --skip native_mapping_boundaries_preserve_guards_break_abi_and_fork_owner # dh-9jtuf 2026-11-05
    )
fi
readonly SKIP_ARGS

mkdir -p "$RESULTS/logs" "$RESULTS/counts" || exit 2
if [[ -z ${TMPDIR:-} ]]; then
    # Unique per run, so concurrent runs never share fixture scratch. It
    # stays under the results dir because tests name it as evidence.
    TMPDIR=$(mktemp -d "$RESULTS/tmp.XXXXXXXX") || exit 2
    export TMPDIR
else
    mkdir -p "$TMPDIR" || exit 2
fi

if [[ -z $PACKAGES ]]; then
    PACKAGES=$(cargo metadata --no-deps --format-version 1 |
        python3 -c 'import json,sys; print(" ".join(sorted(p["name"] for p in json.load(sys.stdin)["packages"])))') || exit 2
fi
read -r -a PACKAGE_LIST <<<"$PACKAGES"
if ((${#PACKAGE_LIST[@]} == 0)); then
    echo "run-percrate-tests.sh: --packages names no packages" >&2
    exit 2
fi
# One row per package: drop repeats, keeping first-seen order.
declare -A SEEN_PACKAGE=()
DEDUPED_PACKAGES=()
for pkg in "${PACKAGE_LIST[@]}"; do
    if [[ -z ${SEEN_PACKAGE[$pkg]:-} ]]; then
        SEEN_PACKAGE[$pkg]=1
        DEDUPED_PACKAGES+=("$pkg")
    fi
done
PACKAGE_LIST=("${DEDUPED_PACKAGES[@]}")
# Which packages have a library target at all, from Cargo's own metadata:
# --lib on a bin-only package is an error, not a no-op.
declare -A HAS_LIBRARY=()
# Captured rather than streamed, because Bash doesn't propagate a failure
# out of a process substitution and an empty answer would silently drop
# --lib from every package.
library_packages=$(cargo metadata --no-deps --format-version 1 |
    python3 -c 'import json,sys; kinds={"lib","rlib","dylib","cdylib","staticlib","proc-macro"}; print("\n".join(p["name"] for p in json.load(sys.stdin)["packages"] if any(kinds & set(t["kind"]) for t in p["targets"])))') ||
    { echo "cargo metadata failed, so no library can be selected" >&2; exit 2; }
while read -r pkg; do [[ -n $pkg ]] && HAS_LIBRARY[$pkg]=1; done <<<"$library_packages"

SCORECARD="$RESULTS/scorecard.tsv"
printf 'package\texit\texecuted\tpassed\tfailed\tskipped\tfiltered\twall_s\tuser_s\tsys_s\n' >"$SCORECARD"
failures=0
for pkg in "${PACKAGE_LIST[@]}"; do
    log="$RESULTS/logs/$pkg.log"
    counts="$RESULTS/counts/$pkg.json"
    start=$SECONDS
    timeout_cmd=()
    if [[ $PERCRATE_TIMEOUT != 0 ]]; then
        timeout_cmd=(timeout --signal=TERM --kill-after=30 "$PERCRATE_TIMEOUT")
    fi
    pkg_features=()
    for feature in $STABLE_FEATURES; do
        [[ $feature == "$pkg"/* ]] && pkg_features+=("$feature")
    done
    feature_args=()
    ((${#pkg_features[@]})) && feature_args=(--features "${pkg_features[*]}")
    # Selection, in the same feature set the tests get: Cargo 1.100 uplifts
    # a cdylib to the profile root only when a selection asks for it, and
    # `cargo test` never does, so without this the preload tests find no
    # library cold and a stale one warm.
    select_args=(--tests)
    [[ -n ${HAS_LIBRARY[$pkg]:-} ]] && select_args+=(--lib)
    "${timeout_cmd[@]}" cargo build -p "$pkg" "${select_args[@]}" "${feature_args[@]}" >"$log" 2>&1
    build_rc=$?
    if ((build_rc != 0)); then
        # A timeout keeps its own code (124, or 137 when --kill-after had
        # to escalate), as the test phase already does; anything else is a
        # build that didn't compile.
        ((build_rc == 124 || build_rc == 137)) || build_rc=2
        echo "$pkg: selecting its library and tests failed (rc $build_rc); see $log" >&2
        failures=$((failures + 1))
        printf '%s\t%s\t?\t?\t?\t?\t?\t%s\t?\t?\n' "$pkg" "$build_rc" "$((SECONDS - start))" >>"$SCORECARD"
        continue
    fi
    # One budget per package, as the header promises: the tests get what
    # the selection build didn't spend, and a build that spent it all is a
    # failure rather than a fresh allowance. wall_s covers both phases
    # while /usr/bin/time wraps only the tests, so the gap between wall and
    # user plus sys is the build, not contention.
    if ((${#timeout_cmd[@]})); then
        remaining=$((PERCRATE_TIMEOUT - (SECONDS - start)))
        if ((remaining <= 0)); then
            echo "$pkg: selection build spent the whole ${PERCRATE_TIMEOUT}s budget" >&2
            failures=$((failures + 1))
            printf '%s\t%s\t?\t?\t?\t?\t?\t%s\t?\t?\n' "$pkg" 124 "$((SECONDS - start))" >>"$SCORECARD"
            continue
        fi
        timeout_cmd=(timeout --signal=TERM --kill-after=30 "$remaining")
    fi
    /usr/bin/time -v "${timeout_cmd[@]}" \
        "$ROOT_DIR/scripts/libtest-counts.rs" run "$counts" -- \
        cargo test -p "$pkg" "${feature_args[@]}" --no-fail-fast \
        -- --test-threads=1 "${SKIP_ARGS[@]}" >>"$log" 2>&1
    rc=$?
    wall=$((SECONDS - start))
    # Tests report a skipped leg with a REVERIE_SKIP line written past
    # libtest's capture, so it lands in the log. The match is deliberately
    # unanchored: libtest prints `test NAME ... ` with no newline before
    # the test body runs, so the marker can land mid-line. Libtest still
    # counts such a leg as passed; the scorecard moves it to skipped.
    skipped=$(grep -c 'REVERIE_SKIP: ' "$log" || true)
    if read -r executed passed filtered counts_extra < <("$ROOT_DIR/scripts/libtest-counts.rs" read "$counts") &&
        [[ -z ${counts_extra:-} && $skipped -le $passed ]]; then
        failed=$((executed - passed))
        passed=$((passed - skipped))
    else
        # Attributable counts are this script's purpose, so a package whose
        # counts cannot be read (or whose skip lines outnumber its passes)
        # fails even when cargo passed, as in validate.sh's counted gates.
        executed='?'; passed='?'; failed='?'; skipped='?'; filtered='?'
        if ((rc == 0)); then
            rc=2
        fi
        echo "$pkg: counts unreadable or inconsistent ($counts); see $log" >&2
    fi
    user=$(awk '/User time \(seconds\)/{value = $NF} END {print value}' "$log")
    sys=$(awk '/System time \(seconds\)/{value = $NF} END {print value}' "$log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$pkg" "$rc" "$executed" "$passed" "$failed" "$skipped" "$filtered" "$wall" "${user:-?}" "${sys:-?}" >>"$SCORECARD"
    printf '%s: exit %s, executed %s passed %s failed %s skipped %s filtered %s (%ss)\n' \
        "$pkg" "$rc" "$executed" "$passed" "$failed" "$skipped" "$filtered" "$wall"
    ((rc == 0)) || failures=$((failures + 1))
done

echo "scorecard: $SCORECARD"
((failures == 0))
