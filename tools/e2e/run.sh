#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

case "$1" in
    Integration|Load) ;;
    *) exit 2 ;;
esac
bin=$(mktemp -d)
trap 'rm -rf -- "$bin"' EXIT
go build -o "$bin/kproxy" ./cmd/kproxy
test "$("$bin/kproxy" version)" = 'kproxy dev'
go test -c -o "$bin/e2e" ./tools/e2e
if [[ $1 == Load ]]; then
    go build -o "$bin/loadtest" ./tools/loadtest
fi

# No interfaces except lo, no default route. A local /32 route lets the
# origin bind without putting its address in kproxy's net.InterfaceAddrs().
# Drop privileges before starting any test or proxy process.
sudo unshare --net -- bash -euc '
    ip link set lo up
    ip route add local 11.0.0.1/32 dev lo table local src 127.0.0.1
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups \
        env KPROXY_BIN="$1/kproxy" LOADTEST_BIN="$1/loadtest" GITHUB_STEP_SUMMARY="$3" \
        "$1/e2e" -test.v -test.timeout=195s -test.run="^Test$2$"
' bash "$bin" "$1" "${GITHUB_STEP_SUMMARY:-}"
