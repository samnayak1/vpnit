#!/usr/bin/env bash
# Re-vendor the Polymorph design system (MIT, github.com/metamorph-labs/polymorph)
# into src/main/resources/vpnit/polymorph, where the three web pages load it from.
#
#   scripts/polymorph-update.sh [version]
#
# Needs Node (npx). Leaves out polymorph-all.js (a 2 MB single-file build the
# pages don't use) and themes/ (per-system files for switching themes at run time).
set -euo pipefail

version=${1:-1.0.20}
repo=$(cd "$(dirname "$0")/.." && pwd)
dest=$repo/src/main/resources/vpnit/polymorph
pkg="@metamorph-labs/polymorph@$version"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

(
  cd "$tmp"
  npx -y "$pkg" init site --framework elements --no-install >/dev/null
  cd site
  npx -y "$pkg" add theme:pop palette:verdigris >/dev/null
)

src=$tmp/site/public/polymorph
for f in polymorph.css theme.css polymorph.js prepaint.js; do
  [[ -s $src/$f ]] || { echo "missing $f in $pkg" >&2; exit 1; }
done

rm -rf "$dest"
mkdir -p "$dest/chunks"
cp "$src"/{polymorph.css,theme.css,polymorph.js,prepaint.js} "$dest/"
cp "$src"/chunks/*.js "$dest/chunks/"

licence=$(find "$HOME/.npm/_npx" -path "*/@metamorph-labs/polymorph/LICENSE" 2>/dev/null | head -1)
if [[ -n $licence ]]; then
  cp "$licence" "$dest/LICENSE"
else
  echo "warning: couldn't find the package LICENSE; keep the old one" >&2
fi
echo "$version" > "$dest/VERSION"

echo "Polymorph $version: $(find "$dest" -type f | wc -l) files, $(du -sh "$dest" | cut -f1)"
