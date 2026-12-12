#!/bin/bash
# Nainstaluje soubory Strážce do DESTDIR (používají ho balíčky RPM/DEB/Arch i install.sh)
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
D="${1:-}"
install -d "$D/usr/share/strazce" "$D/usr/bin" "$D/usr/libexec/strazce"
cp -r "$SRC/strazce_app" "$D/usr/share/strazce/"
find "$D/usr/share/strazce" -name "__pycache__" -type d -prune -exec rm -rf {} +
install -m 0644 "$SRC/strazce.py" "$D/usr/share/strazce/strazce.py"
install -m 0755 "$SRC/data/strazce.sh" "$D/usr/bin/strazce"
install -m 0755 "$SRC/helper/strazce-helper" "$D/usr/libexec/strazce/strazce-helper"
install -Dm 0644 "$SRC/data/cz.krovak1.strazce.policy" "$D/usr/share/polkit-1/actions/cz.krovak1.strazce.policy"
install -Dm 0644 "$SRC/data/strazce.desktop" "$D/usr/share/applications/strazce.desktop"
install -Dm 0644 "$SRC/data/strazce.svg" "$D/usr/share/icons/hicolor/scalable/apps/strazce.svg"
install -Dm 0755 "$SRC/data/strazce-dolphin.desktop" "$D/usr/share/kio/servicemenus/strazce.desktop"
install -Dm 0755 "$SRC/data/strazce-dolphin.desktop" "$D/usr/share/kservices5/ServiceMenus/strazce.desktop"
install -Dm 0644 "$SRC/data/strazce.nemo_action" "$D/usr/share/nemo/actions/strazce.nemo_action"
