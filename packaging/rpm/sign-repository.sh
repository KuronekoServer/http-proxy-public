#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 KuronekoServer
set -euo pipefail

# Only the verified copies under packages/ are signed. Release assets stay intact.
fingerprint=761C88664AD2E6170C2D8F1759202A1FABDC3D51
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
export GNUPGHOME
GNUPGHOME=$(mktemp -d)
cleanup() {
    gpgconf --kill gpg-agent || true
    rm -rf -- "$GNUPGHOME"
}
trap cleanup EXIT
umask 077
printf '%s' "$PPA_GPG_PASSPHRASE" > "$GNUPGHOME/pass"
unset PPA_GPG_PASSPHRASE
printf '%s' "$PPA_GPG_PRIVATE_KEY" | gpg --batch --import
unset PPA_GPG_PRIVATE_KEY
actual=$(gpg --batch --with-colons --list-secret-keys "$fingerprint" | awk -F: '$1=="fpr" && !seen++ {print $10}')
[[ $actual == "$fingerprint" ]]
umask 022
mkdir site
cp packaging/rpm/kproxy.repo site/
gpg --batch --armor --export "$fingerprint" > site/RPM-GPG-KEY-kproxy
rpmkeys --dbpath "$GNUPGHOME/rpmdb" --import site/RPM-GPG-KEY-kproxy
for arch in x86_64 aarch64; do
    dir="site/rpm/$arch"
    mkdir -p "$dir"
    file="$dir/kproxy-$VERSION-1.$arch.rpm"
    cp "packages/${file##*/}" "$file"
    [[ $(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$file") == "kproxy-$VERSION-1.$arch" ]]
    rpmsign --define "_gpg_name $fingerprint" --define "__gpg /usr/bin/gpg" \
        --define "_gpg_digest_algo sha256" \
        --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $GNUPGHOME/pass" \
        --addsign "$file"
    rpmkeys --dbpath "$GNUPGHOME/rpmdb" --checksig --verbose "$file" | tee "$GNUPGHOME/result"
    grep -Eq 'Signature.*: OK' "$GNUPGHOME/result"
    createrepo_c --checksum sha256 --compress-type gz --no-database "$dir"
    xml="$dir/repodata/repomd.xml"
    gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
        --local-user "$fingerprint" --armor --detach-sign "$xml"
    gpg --batch --verify "$xml.asc" "$xml"
done
