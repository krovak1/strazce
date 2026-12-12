#!/bin/bash
# Nahraje Strážce na GitHub (krovak1/strazce). S parametrem "release" vytvoří i tag → GitHub Actions sestaví balíčky.
set -e
cd "$(dirname "$0")"
REPO="krovak1/strazce"
VER=$(python3 -c "import re;print(re.search(r'VERSION = \"([^\"]+)\"', open('strazce_app/config.py').read()).group(1))")
[ -d .git ] || { git init -b main; git config core.autocrlf input; }
if ! git remote get-url origin >/dev/null 2>&1; then
  if command -v gh >/dev/null && ! gh repo view "$REPO" >/dev/null 2>&1; then
    gh repo create "$REPO" --private --source . --remote origin
  else
    git remote add origin "https://github.com/$REPO.git"
  fi
fi
git add -A
git commit -m "${1:-Strážce $VER}" || echo "Žádné změny k uložení."
git push -u origin main
if [ "${1:-}" = "release" ] || [ "${2:-}" = "release" ]; then
  git tag -f "v$VER"
  git push -f origin "v$VER"
  echo "✔ Tag v$VER odeslán – GitHub Actions sestaví RPM, DEB a Arch balíček do Releases."
fi
echo "✔ Hotovo: https://github.com/$REPO"
