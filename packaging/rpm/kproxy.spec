# SPDX-License-Identifier: Apache-2.0
# The release build supplies the stripped, static Go binary.
%global debug_package %{nil}
%global _build_id_links none
# Keep it byte for byte: do not let the RPM macros strip it again.
%global __strip /bin/true

Name:           kproxy
Version:        %{kproxy_version}
Release:        1
Summary:        Forward proxy for HTTP, HTTP/2, HTTP/3 and SOCKS5
License:        Apache-2.0
URL:            https://github.com/KuronekoServer/kproxy
Packager:       KuronekoServer <mirrors@krnk.org>
Vendor:         KuronekoServer <mirrors@krnk.org>
Source0:        kproxy.tar
ExclusiveArch:  x86_64 aarch64
BuildRequires:  systemd-rpm-macros
Requires:       ca-certificates, tzdata
Requires(pre):  shadow-utils, /usr/bin/getent
%systemd_requires

%description
kproxy provides client and destination access controls, connection and
bandwidth limits, automatic bans and verifiable access logs. The service
is disabled on installation and accepts only local connections by default.

%prep
%setup -q -c

%install
install -Dm755 kproxy %{buildroot}%{_bindir}/kproxy
install -Dm644 debian/kproxy.service %{buildroot}%{_unitdir}/kproxy.service
install -Dm644 debian/kproxy.1 %{buildroot}%{_mandir}/man1/kproxy.1
install -d %{buildroot}%{_presetdir}
echo 'disable kproxy.service' > %{buildroot}%{_presetdir}/00-kproxy.preset
install -d %{buildroot}%{_sysconfdir}/kproxy \
    %{buildroot}%{_sharedstatedir}/kproxy %{buildroot}%{_localstatedir}/log/kproxy
sed -f packaging/config.sed config.example.yaml > %{buildroot}%{_sysconfdir}/kproxy/config.yaml

%check
test "$(%{buildroot}%{_bindir}/kproxy version)" = "kproxy %{version}"

%pre
getent group kproxy >/dev/null || groupadd -r kproxy || exit 1
getent passwd kproxy >/dev/null || useradd -r -g kproxy -d /var/lib/kproxy -M -s /sbin/nologin kproxy || exit 1

%post
%systemd_post kproxy.service

%preun
%systemd_preun kproxy.service

%postun
%systemd_postun_with_restart kproxy.service

%files
%license LICENSE NOTICE
%doc README.md docs
%{_bindir}/kproxy
%{_mandir}/man1/kproxy.1*
%{_unitdir}/kproxy.service
%{_presetdir}/00-kproxy.preset
%dir %attr(0750,root,kproxy) %{_sysconfdir}/kproxy
%config(noreplace) %attr(0640,root,kproxy) %{_sysconfdir}/kproxy/config.yaml
%dir %attr(0750,kproxy,kproxy) %{_sharedstatedir}/kproxy
%dir %attr(0750,kproxy,kproxy) %{_localstatedir}/log/kproxy

%changelog
* Thu Dec 31 2026 KuronekoServer <mirrors@krnk.org> - 0.7.0-1
- Add TLS proxy prompts and preserve the original URL after consent.

* Tue Dec 29 2026 KuronekoServer <mirrors@krnk.org> - 0.6.0-1
- Support port ranges and allow all ports except 25 by default for HTTP and CONNECT.

* Tue Dec 29 2026 KuronekoServer <mirrors@krnk.org> - 0.5.0-1
- Initial RPM package for Enterprise Linux 9 and 10.
