#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

version=${1:?expected version without v}
arch=${2:?expected native architecture}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $arch =~ ^(amd64|arm64)$ ]]
[[ $(dpkg --print-architecture) == "$arch" && $(go env GOARCH) == "$arch" ]]
cd "$(dirname "$0")/.."
out="$PWD/dist/release"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
src="$work/kproxy-$version"
mkdir "$src"
git archive --format=tar HEAD | tar -xf - -C "$src"
cd "$src"
go version
go mod vendor
go mod verify
export GOPROXY=off GOFLAGS=-mod=vendor

var=github.com/KuronekoServer/http-proxy-public/internal/version.Version
go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X $var=$version" -o "$work/kproxy" ./cmd/kproxy
archive="$out/kproxy_${version}_linux_$arch.tar.gz"
tar --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -cf - LICENSE NOTICE README.md config.example.yaml deploy/kproxy.service -C "$work" kproxy | gzip -n > "$archive"
mkdir "$work/check"
tar -xzf "$archive" -C "$work/check"
for file in LICENSE NOTICE README.md config.example.yaml deploy/kproxy.service; do
    cmp "$file" "$work/check/$file"
done
test "$("$work/check/kproxy" version)" = "kproxy $version"
readelf -l "$work/check/kproxy" > "$work/headers"
if grep -q INTERP "$work/headers"; then
    echo "Unexpected dynamic interpreter in kproxy" >&2
    exit 1
fi

chmod 755 debian/{rules,kproxy.postinst,kproxy.postrm}
sed -i "1s/^kproxy (.*) [^;]*;/kproxy ($version-1) stable;/" debian/changelog
test "$(dpkg-parsechangelog -S Version)" = "$version-1"
dpkg-buildpackage -b -us -uc -Ppkg.kproxy.github
deb="kproxy_${version}-1_$arch.deb"
test "$(dpkg-deb -f "../$deb" Version)" = "$version-1"
test "$(dpkg-deb -f "../$deb" Architecture)" = "$arch"
dpkg-deb -x "../$deb" "$work/extracted"
test "$("$work/extracted/usr/bin/kproxy" version)" = "kproxy $version"
cp "../$deb" "$out/"
