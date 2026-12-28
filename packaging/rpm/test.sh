#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail
unit=kproxy.service
config=/etc/kproxy/config.yaml
trap 'journalctl -b -u "$unit" --no-pager || true' ERR
[[ $(readlink /proc/1/exe) == */systemd ]]
timeout 30 bash -c 'until test -S /run/systemd/private; do sleep 1; done'
state=$(timeout 60 systemctl is-system-running --wait) || test "$state" = degraded

dnf -y --setopt=tsflags= install /packages/*.rpm /usr/bin/curl util-linux diffutils
test "$(kproxy version)" = "kproxy $(rpm -q --qf '%{VERSION}' kproxy)"
rpm -q --qf '[%{FILENAMES} %{FILEFLAGS:fflags}\n]' kproxy | grep -Fx "$config cn"
test "$(systemctl is-enabled "$unit")" = disabled
test "$(systemctl is-active "$unit")" = inactive
test "$(getent passwd kproxy | cut -d: -f6)" = /var/lib/kproxy
test "$(stat -c '%U:%G:%a' "$config")" = root:kproxy:640
cmp /packages/default.yaml "$config"
for dir in /var/log/kproxy /var/lib/kproxy; do
    test "$(stat -c '%U:%G:%a' "$dir")" = kproxy:kproxy:750
done

rpm -U --replacepkgs /packages/*.rpm
test "$(systemctl is-active "$unit")" = inactive
cmp /packages/default.yaml "$config"

answers() {
    curl -q --noproxy '*' --fail --silent --show-error --max-time 5 \
        --retry 5 --retry-connrefused --retry-max-time 15 http://127.0.0.1:8080/robots.txt \
        | grep -Fx 'Disallow: /'
    systemctl is-active --quiet "$unit"
    test "$(systemctl show -p NRestarts --value "$unit")" = 0
}

systemctl start "$unit"
answers
pid=$(systemctl show -p MainPID --value "$unit")
test "$pid" -gt 0
echo '# local edit' >> "$config"
cp "$config" /tmp/edited.yaml
rpm -U --replacepkgs /packages/*.rpm
cmp /tmp/edited.yaml "$config"
# The systemd transaction trigger may queue a restart asynchronously.
for attempt in {1..30}; do
    newpid=$(systemctl show -p MainPID --value "$unit")
    if [[ $newpid -gt 0 && $newpid != "$pid" ]]; then break; fi
    sleep 1
done
test "$newpid" -gt 0
test "$newpid" != "$pid"
answers
test "$(systemctl is-enabled "$unit")" = disabled

runuser -u kproxy -- touch /var/lib/kproxy/keep
cp /usr/bin/kproxy /usr/local/bin/kproxy
rpm -e kproxy
test "$(systemctl is-active "$unit")" = inactive
test ! -d "/proc/$newpid"
cmp /tmp/edited.yaml "$config.rpmsave"
test -f /var/lib/kproxy/keep
grep -F '"url":"/robots.txt"' /var/log/kproxy/access-*.jsonl
runuser -u kproxy -- /usr/local/bin/kproxy logs verify -config "$config.rpmsave"
