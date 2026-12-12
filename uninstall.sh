#!/bin/bash
set -e
[ "$(id -u)" -eq 0 ] || exec sudo bash "$0" "$@"
systemctl disable --now strazce-onaccess.service 2>/dev/null || true
rm -f /etc/systemd/system/strazce-onaccess.service
rm -rf /usr/share/strazce /usr/libexec/strazce /usr/bin/strazce
rm -f /usr/share/polkit-1/actions/cz.krovak1.strazce.policy /usr/share/applications/strazce.desktop \
      /usr/share/icons/hicolor/scalable/apps/strazce.svg /usr/share/kio/servicemenus/strazce.desktop \
      /usr/share/kservices5/ServiceMenus/strazce.desktop /usr/share/nemo/actions/strazce.nemo_action
echo "✔ Odinstalováno. Uživatelská data zůstala v ~/.local/share/strazce a ~/.config/strazce."
