Name:           strazce
Version:        2.1.0
Release:        1%{?dist}
Summary:        Strážce – antivirus pro Linux postavený na ClamAV
License:        GPL-3.0-or-later
URL:            https://github.com/krovak1/strazce
Source0:        strazce-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3 python3-pyqt6 qt6-qtsvg python3-watchdog
Requires:       clamav clamd polkit libnotify
Requires:       (clamav-freshclam or clamav-update)
Recommends:     clamav-data
Recommends:     firewalld
Suggests:       rkhunter

%description
Antivirus s moderním grafickým rozhraním nad jádrem ClamAV: chytrá a úplná kontrola,
ochrana v reálném čase (inotify + clamd, volitelně clamonacc), karanténa, automatické
aktualizace, plánované kontroly, kontrola USB a kontextová nabídka v Dolphinu.

%prep
%autosetup

%build

%install
bash packaging/install-files.sh %{buildroot}

%files
%{_bindir}/strazce
%{_datadir}/strazce
%{_libexecdir}/strazce
%{_datadir}/polkit-1/actions/cz.krovak1.strazce.policy
%{_datadir}/applications/strazce.desktop
%{_datadir}/icons/hicolor/scalable/apps/strazce.svg
%attr(0755,root,root) %{_datadir}/kio/servicemenus/strazce.desktop
%attr(0755,root,root) %{_datadir}/kservices5/ServiceMenus/strazce.desktop
%{_datadir}/nemo/actions/strazce.nemo_action

%post
gtk-update-icon-cache -q %{_datadir}/icons/hicolor 2>/dev/null || :
update-desktop-database -q 2>/dev/null || :

%preun
if [ $1 -eq 0 ]; then
  systemctl disable --now strazce-onaccess.service 2>/dev/null || :
  rm -f /etc/systemd/system/strazce-onaccess.service
fi

%changelog
* Sun Dec 13 2026 Marek Chromý <marekchromy@seznam.cz> - 2.1.0-1
- English localization (automatic by system language, switch in Settings)
- Czech/English helper messages, desktop entries, Dolphin and Nemo menus, polkit

* Sun Dec 13 2026 Marek Chromý <marekchromy@seznam.cz> - 2.0.0-1
- Firewall a síť: profily sítí, aplikace a služby, režim úkrytu, dotaz na novou síť
- Bezpečné DNS: AdGuard, DNS4EU, Quad9, Cloudflare, CZ.NIC, Google (DNS-over-TLS)
- Soukromí: hlídání kamery a mikrofonu, vypnutí kamery, ztlumení mikrofonu
- Zabezpečení: skóre zabezpečení, antispyware a kontrola rootkitů

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.7-1
- Oprava: vlastní kontrola a kontrola USB/dalších disků v /run/media našla vždy 0 souborů
- Vlastní kontrola: výběr složky, souborů nebo připojeného disku; úplná kontrola zahrnuje místní disky

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.6-1
- Ochrana v reálném čase: autotest clamd, záloha přes stream a clamscan (SELinux), vlákno ochrany nikdy tiše nespadne
- Test ochrany ukazuje podrobnou diagnostiku

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.5-1
- Nižší spotřeba paměti: kontroly přes sdílenou databázi clamd, bez zdvojení RAM při aktualizaci
- Úsporný režim paměti (bez clamd)
- Úroveň ochrany a vlastní signatury se automaticky předávají clamd

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.4-1
- Průvodce prvním spuštěním: automatická instalace a nastavení všeho potřebného

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.3-1
- Světlý režim Mušle
- Automatické stažení jádra ClamAV (distribuce, záložně oficiální vydání)

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.2-1
- Zpřístupnění soketu clamd na Fedoře (/run/clamd.scan 0710)

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.1-1
- Oprava detekce služby clamd@scan na Fedoře

* Sat Dec 12 2026 Marek Chromý <marekchromy@seznam.cz> - 1.0.0-1
- První vydání
