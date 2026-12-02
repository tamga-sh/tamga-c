#!/bin/sh
# Smoke test for hardware fingerprint detection on a real machine.
#
#   sh Scripts/hw-smoke.sh <hardware_fingerprint example> [<source that must read>...]
#
# Two things are checked, and the log says which source did what:
#
#  1. Every source is read on its own (pinned) and must either print the same
#     `<hex> <label>` line twice or fail with exit status 1 and a reason on
#     stderr -- never crash, hang, differ between runs or print anything else.
#     "Nothing readable" is a valid answer on a CI runner (an unprivileged
#     process in a VM often has only a MAC), so this alone asserts no source.
#  2. Each source named after the executable MUST read. They are the sources the
#     CI log of that runner shows reading; the matrix below prints what every
#     other source returned, so an expectation is only ever added from evidence.
#
# The default detection (no pin) is checked the same way as in 1.
set -u

EXE=${1:?usage: hw-smoke.sh <hardware_fingerprint executable> [<expected source>...]}
shift
NS=01926b3e-0000-7000-8000-0000000000aa
SOURCES="smbios-system-uuid smbios-serial platform-uuid boot-disk-serial permanent-mac os-machine-id"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail=0

# run <args...>: leaves stdout in $TMP/out, stderr in $TMP/err, status in $status.
run() {
    "$EXE" "$NS" "$@" >"$TMP/out" 2>"$TMP/err"
    status=$?
}

# check_stable <label> <args...>: prints one line, returns 0 when the source read.
check_stable() {
    label=$1
    shift
    run "$@"
    first=$(cat "$TMP/out")
    s1=$status
    run "$@"
    if [ "$s1" != "$status" ] || [ "$first" != "$(cat "$TMP/out")" ]; then
        echo "FAIL $label: not stable between two runs (exit $s1/$status)" >&2
        fail=1
        return 2
    fi
    case $s1 in
    0)
        if ! printf '%s\n' "$first" | grep -Eq '^[0-9a-f]{64} (smbios-system-uuid|smbios-serial|platform-uuid|boot-disk-serial|permanent-mac|os-machine-id)$'; then
            echo "FAIL $label: malformed output line" >&2
            fail=1
            return 2
        fi
        echo "  $label: read"
        return 0
        ;;
    1)
        if [ -n "$first" ] || [ ! -s "$TMP/err" ]; then
            echo "FAIL $label: exit 1 must print nothing to stdout and a reason to stderr" >&2
            fail=1
            return 2
        fi
        echo "  $label: not read ($(tr '\n' ' ' <"$TMP/err" | sed 's/ *$//'))"
        return 1
        ;;
    *)
        echo "FAIL $label: unexpected exit status $s1" >&2
        cat "$TMP/err" >&2
        fail=1
        return 2
        ;;
    esac
}

echo "default detection:"
check_stable default

echo "each source on its own:"
for source in $SOURCES; do
    check_stable "$source" --source "$source" --allow-os-install-ids
    result=$?
    for expected in "$@"; do
        if [ "$expected" = "$source" ] && [ "$result" != 0 ]; then
            echo "FAIL $source was expected to read on this runner and did not" >&2
            fail=1
        fi
    done
done
exit $fail
