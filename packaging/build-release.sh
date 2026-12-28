#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

version=${1:?expected version without v}
arch=${2:?expected native architecture}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $arch =~ ^(amd64|arm64)$ ]]
[[ $(dpkg --print-architecture) == "$arch" && $(go env GOARCH) == "$arch" ]]
[[ $# == 2 || ( $# == 3 && $3 == --rpm-only ) ]]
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
if [[ ${3:-} == --rpm-only ]]; then archive="$work/kproxy.tar.gz"; fi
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

# Package the exact binary checked above, using EL 9's RPM and systemd macros.
mkdir "$work/rpm"
cp packaging/rpm/kproxy.spec "$work/rpm/"
tar -cf "$work/rpm/kproxy.tar" LICENSE NOTICE README.md docs config.example.yaml \
    packaging/config.sed debian/kproxy.service debian/kproxy.1 -C "$work" kproxy
docker run --rm -i -v "$work/rpm:/input:ro" -v "$out:/out" -e SOURCE_DATE_EPOCH \
    almalinux:9 bash -seu -o pipefail -- "$version" "$(uname -m)" <<'RPM'
dnf -y install rpm-build redhat-rpm-config systemd-rpm-macros tar cpio diffutils
rpmbuild -bb --define '_sourcedir /input' --define "kproxy_version $1" /input/kproxy.spec
rpmfile="$HOME/rpmbuild/RPMS/$2/kproxy-$1-1.$2.rpm"
test "$(rpm -qp --qf '%{VERSION}-%{RELEASE}.%{ARCH}' "$rpmfile")" = "$1-1.$2"
cd /tmp
rpm2cpio "$rpmfile" | cpio -id ./usr/bin/kproxy
test "$(./usr/bin/kproxy version)" = "kproxy $1"
tar -xOf /input/kproxy.tar kproxy | cmp - ./usr/bin/kproxy
cp "$rpmfile" /out/
RPM
if [[ ${3:-} == --rpm-only ]]; then exit 0; fi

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
