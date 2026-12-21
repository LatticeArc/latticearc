#!/usr/bin/env bash
# Decides a workflow's aggregate status from the results of the jobs it needs.
#
#   scripts/ci/status_gate.sh NAME=RESULT [NAME:required=RESULT ...]
#   scripts/ci/status_gate.sh --self-test
#
# Passes only when every RESULT is `success` or `skipped` (a path filter on a
# pull request); a `:required` job must be `success`. Everything else fails,
# including values this script does not know: when no runner picks a job up,
# GitHub reports it as `abandoned`, which its documentation of
# `needs.<job>.result` does not list. A gate that looked for `failure` alone, or
# for `failure` and `cancelled`, passed with jobs that never ran.
#
# Exit: 0 pass, 1 a job did not pass, 64 wrong use (a gate given nothing to
# check must not pass).
# Bash 3.2 compatible.
set -euo pipefail

gate() {
    local pair name result failed=""
    [ $# -gt 0 ] || { echo "status_gate: no jobs given" >&2; return 64; }
    for pair in "$@"; do
        name="${pair%%=*}"
        result="${pair#*=}"
        if [ "$name" = "$pair" ] || [ -z "$name" ]; then
            echo "status_gate: expected NAME=RESULT, got '$pair'" >&2
            return 64
        fi
        echo "$name: ${result:-(no result)}"
        case "$result" in
            success) ;;
            skipped) case "$name" in *:required) failed="$failed ${name%:required}" ;; esac ;;
            *) failed="$failed ${name%:required}" ;;
        esac
    done
    if [ -n "$failed" ]; then
        echo "::error::These jobs did not pass:$failed"
        return 1
    fi
    echo "Every job passed or was skipped."
}

self_test() {
    local bad=0
    expect() {
        local want="$1" got=0
        shift
        gate "$@" >/dev/null 2>&1 || got=$?
        if [ "$got" != "$want" ]; then
            echo "self-test: '$*' gave $got, expected $want" >&2
            bad=1
        fi
    }
    expect 0 a=success
    expect 0 a=success b=skipped
    expect 1 a=failure
    expect 1 a=cancelled
    expect 1 a=abandoned
    expect 1 a=timed_out
    expect 1 a=some_future_value
    expect 1 a=Success
    expect 1 a=
    expect 1 a=success b=abandoned c=success
    expect 1 a=abandoned b=success
    expect 0 a:required=success b=skipped
    expect 1 a:required=skipped
    expect 1 a:required=abandoned
    expect 1 a=failure=success
    expect 1 a:required=cancelled
    expect 64
    expect 64 success
    expect 64 =success
    [ "$bad" = 0 ] || return 1
    echo "status_gate self-test passed"
}

case "${1:-}" in
    --self-test) self_test ;;
    *) gate "$@" ;;
esac
