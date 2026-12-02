#!/bin/sh
# Smoke test for hardware fingerprint detection on a real machine.
#
#   sh Scripts/hw-smoke.sh <path-to-hardware_fingerprint-example>
#
# Detection must either print the same `<hex> <source label>` line twice, or
# fail with exit status 1 and a reason for every source it tried on stderr --
# and never crash, hang or print anything else. "It found nothing" is a valid
# outcome on a CI runner (an unprivileged process in a VM often has only a MAC
# address); what is not valid is a crash, a malformed line, or silence.
#
# Prints which of the two it was, so the CI log says what this runner offered.
set -u

EXE=${1:?usage: hw-smoke.sh <hardware_fingerprint executable>}
NS=01926b3e-0000-7000-8000-0000000000aa

first=$("$EXE" "$NS" 2>/tmp/hw-smoke-err1.$$)
status1=$?
second=$("$EXE" "$NS" 2>/tmp/hw-smoke-err2.$$)
status2=$?
trap 'rm -f /tmp/hw-smoke-err1.$$ /tmp/hw-smoke-err2.$$' EXIT

if [ "$status1" != "$status2" ] || [ "$first" != "$second" ]; then
    echo "detection is not stable: exit $status1/$status2, '$first' vs '$second'" >&2
    exit 1
fi

case $status1 in
0)
    if ! printf '%s\n' "$first" | grep -Eq '^[0-9a-f]{64} (smbios-system-uuid|smbios-serial|platform-uuid|boot-disk-serial|permanent-mac|os-machine-id)$'; then
        echo "malformed output line: $first" >&2
        exit 1
    fi
    echo "detected: ${first#* }"
    ;;
1)
    if [ -n "$first" ]; then
        echo "stdout must be empty when nothing is usable, got: $first" >&2
        exit 1
    fi
    if [ ! -s /tmp/hw-smoke-err1.$$ ]; then
        echo "exit 1 without a reason on stderr" >&2
        exit 1
    fi
    echo "no usable source on this machine; reasons:"
    cat /tmp/hw-smoke-err1.$$
    ;;
*)
    echo "unexpected exit status $status1" >&2
    cat /tmp/hw-smoke-err1.$$ >&2
    exit 1
    ;;
esac
