#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

default_series=(jammy noble resolute stonking)

usage() {
    echo "Usage: $0 VERSION [SERIES ...] [--ref REF] [--revision N] [--keyid KEYID] [--upload ppa:OWNER/NAME]" >&2
    exit 2
}

[[ $# -ge 1 && $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage
version=$1
shift
series=()
ref=HEAD
revision=1
keyid=
upload=
while (($#)); do
    case "$1" in
        --ref)      ref=${2:?missing ref}; shift 2 ;;
        --revision) revision=${2:?missing revision}; shift 2 ;;
        --keyid)    keyid=${2:?missing key ID}; shift 2 ;;
        --upload)   upload=${2:?missing PPA}; shift 2 ;;
        *) [[ $1 =~ ^[a-z]+$ ]] || usage
           series+=("$1"); shift ;;
    esac
done
[[ $revision =~ ^[1-9][0-9]*$ ]] || usage
[[ -z $keyid || $keyid =~ ^(0x)?[[:xdigit:]]{8,64}$ ]] || usage
if [[ -n $upload ]]; then
    [[ $upload =~ ^ppa:[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$ ]] || usage
    [[ -n $keyid ]] || { echo "Upload requires --keyid" >&2; exit 2; }
fi
if ((${#series[@]} == 0)); then
    series=("${default_series[@]}")
fi

cd "$(dirname "$0")/../.."
commit=$(git rev-parse --verify --end-of-options "$ref^{commit}")
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$commit")
export GOWORK=off GOTOOLCHAIN=local
umask 022
out="$PWD/dist/ppa"
mkdir -p "$out"
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
name="kproxy-$version"
src="$work/$name"
git archive --format=tar --prefix="$name/" "$commit" | tar -xf - -C "$work"
mv "$src/debian" "$work/debian"
(
    cd "$src"
    go mod vendor
    go mod verify
    GOFLAGS=-mod=vendor GOPROXY=off CGO_ENABLED=0 go list -deps ./... >/dev/null
)

# Each series must reference byte-identical upstream sources, without debian/.
cd "$work"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' -cf - "$name" | gzip -n > "kproxy_${version}.orig.tar.gz"
mv debian "$src/debian"
chmod 755 "$src"/debian/{rules,kproxy.postinst,kproxy.postrm}

changes=()
for suite in "${series[@]}"; do
    debversion="$version-0ppa$revision~${suite}1"
    file="kproxy_${debversion}_source.changes"
    [[ ! -e $file ]] || { echo "Duplicate series: $suite" >&2; exit 2; }
    (
        cd "$src"
        sed -i "1s/^kproxy (.*) [^;]*;/kproxy ($debversion) $suite;/" debian/changelog
        [[ $(dpkg-parsechangelog -S Version) == "$debversion" ]]
        [[ $(dpkg-parsechangelog -S Distribution) == "$suite" ]]
        # The Go build dependency is only needed by the binary builder.
        dpkg-buildpackage -S -sa -us -uc -d
    )
    [[ -s $file ]]
    if [[ -n $keyid ]]; then
        debsign -k"$keyid" "$file"
    fi
    changes+=("$file")
done

mv kproxy_* "$out/"
cd "$out"
for file in "${changes[@]}"; do
    echo "Built $out/$file"
    if [[ -n $upload ]]; then
        dput "$upload" "$file"
    fi
done
