#!/bin/bash
# Instalace Strážce bez balíčku (doinstaluje i závislosti)
set -e
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || exec sudo bash "$0" "$@"
. /etc/os-release
case "$ID $ID_LIKE" in
  *fedora*|*rhel*) dnf install -y python3-pyqt6 qt6-qtsvg python3-watchdog clamav clamd polkit libnotify; dnf install -y clamav-freshclam || dnf install -y clamav-update ;;
  *debian*|*ubuntu*) apt-get update; apt-get install -y python3-pyqt6 python3-pyqt6.qtsvg python3-watchdog clamav clamav-daemon clamav-freshclam pkexec libnotify-bin || apt-get install -y python3-pyqt6 python3-pyqt6.qtsvg python3-watchdog clamav clamav-daemon clamav-freshclam policykit-1 libnotify-bin ;;
  *arch*|*manjaro*) pacman -S --needed --noconfirm python-pyqt6 qt6-svg python-watchdog clamav polkit libnotify ;;
  *) echo "Neznámá distribuce – nainstalujte závislosti ručně." ;;
esac
bash packaging/install-files.sh ""
gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true
update-desktop-database -q 2>/dev/null || true
echo "✔ Strážce nainstalován. Spusťte ho z nabídky aplikací (příkaz: strazce)."
