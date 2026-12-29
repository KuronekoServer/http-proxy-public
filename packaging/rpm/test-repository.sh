#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

base=https://kuronekoserver.github.io/kproxy
repo=/etc/yum.repos.d/kproxy.repo
if [[ ${1:-} == live ]]; then
    curl -fsSL --retry 3 "$base/kproxy.repo" -o "$repo"
else
    sed "s|$base|file:///site|g" /site/kproxy.repo > "$repo"
fi
grep -Fx 'gpgcheck=1' "$repo"
grep -Fx 'repo_gpgcheck=1' "$repo"
dnf -y --disablerepo='*' --enablerepo=kproxy --refresh makecache
dnf -y install "kproxy-$VERSION-1.$(uname -m)"
test "$(kproxy version)" = "kproxy $VERSION"
rpm -q kproxy
