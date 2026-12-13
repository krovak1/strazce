#!/bin/bash
# Sestaví balíčky Strážce: tar.gz + DEB (+ RPM a Arch, pokud jsou k dispozici nástroje)
set -e
cd "$(dirname "$0")"
VER=$(python3 -c "import re;print(re.search(r'VERSION = \"([^\"]+)\"', open('strazce_app/config.py').read()).group(1))")
DIST="$PWD/dist"; rm -rf "$DIST"; mkdir -p "$DIST"
echo "== Strážce $VER =="

# zdrojový archiv
TMP=$(mktemp -d)
mkdir "$TMP/strazce-$VER"
cp -r strazce.py strazce_app helper data packaging README.md README.cs.md LICENSE install.sh uninstall.sh "$TMP/strazce-$VER/"
find "$TMP" -name "__pycache__" -type d -prune -exec rm -rf {} +
tar -C "$TMP" -czf "$DIST/strazce-$VER.tar.gz" "strazce-$VER"
echo "✔ $DIST/strazce-$VER.tar.gz"

# DEB
if command -v dpkg-deb >/dev/null; then
  R="$TMP/deb"; mkdir -p "$R/DEBIAN"
  bash packaging/install-files.sh "$R"
  sed "s/@VERSION@/$VER/" packaging/debian/control.in > "$R/DEBIAN/control"
  install -m 0755 packaging/debian/postinst packaging/debian/prerm "$R/DEBIAN/"
  dpkg-deb --root-owner-group --build "$R" "$DIST/strazce_${VER}_all.deb" >/dev/null
  echo "✔ $DIST/strazce_${VER}_all.deb"
fi

# RPM
if command -v rpmbuild >/dev/null; then
  RB="$TMP/rpmbuild"; mkdir -p "$RB"/{SOURCES,SPECS,BUILD,RPMS,SRPMS}
  cp "$DIST/strazce-$VER.tar.gz" "$RB/SOURCES/"
  rpmbuild --define "_topdir $RB" -bb packaging/strazce.spec >/dev/null
  cp "$RB"/RPMS/noarch/*.rpm "$DIST/"
  echo "✔ RPM: $(ls "$DIST"/*.rpm)"
fi

# Arch
if command -v makepkg >/dev/null && [ "$(id -u)" -ne 0 ]; then
  A="$TMP/arch"; mkdir -p "$A"
  cp packaging/PKGBUILD "$DIST/strazce-$VER.tar.gz" "$A/"
  (cd "$A" && makepkg -f --nodeps >/dev/null)
  cp "$A"/*.pkg.tar.zst "$DIST/"
  echo "✔ Arch: $(ls "$DIST"/*.pkg.tar.zst)"
fi
rm -rf "$TMP"
echo "Hotovo → $DIST"
