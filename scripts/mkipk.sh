#!/bin/sh
# Сборка универсальных .ipk. Использование: scripts/mkipk.sh [версия] (сначала scripts/build.sh той же версии)
# Результат: dist/ipk/corepanel_<версия>_all_<openwrt|entware>.ipk
set -eu
cd "$(dirname "$0")/.."
VER="${1:-0.1.0}"
# в метаданных пакета dev-версия «0.1.82-dev.3» записывается как «0.1.82~dev3» (так opkg считает её старше 0.1.82)
PKGVER=$(printf %s "$VER" | sed 's/-dev\.\([0-9]*\)/~dev\1/;s/-dev$/~dev0/')
OUT="$PWD/dist/ipk"; mkdir -p "$OUT"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT

for var in openwrt entware; do
  w="$T/$var"; mkdir -p "$w/data" "$w/control"
  if [ "$var" = openwrt ]; then
    install -D -m 755 scripts/ipk/openwrt.init "$w/data/etc/init.d/corepanel"
    deps=""
  else
    install -D -m 755 scripts/ipk/entware.init "$w/data/opt/etc/init.d/S99corepanel"
    deps="Depends: curl, ca-bundle" # встроенный wget в Entware не всегда умеет HTTPS
  fi
  python3 -I scripts/pkg/render.py "$VER" "$var" "$w/control"
  chmod 755 "$w/control/preinst" "$w/control/postinst" "$w/control/prerm"
  size=$(du -sk "$w/data" | cut -f1); size=$((size*1024))
  cat > "$w/control/control" <<EOS
Package: corepanel
Version: $PKGVER
Source: corepanel
Section: net
Priority: optional
Maintainer: corepanel
Architecture: all
Installed-Size: $size
Description: Web panel for amnezia-box (downloads the binary on install)
EOS
  [ -z "$deps" ] || sed -i "/^Version:/a $deps" "$w/control/control"
  TAR="tar --owner=0 --group=0 --numeric-owner --format=gnu"
  ( cd "$w/control" && $TAR -czf ../control.tar.gz ./control ./preinst ./postinst ./prerm )
  ( cd "$w/data"    && $TAR -czf ../data.tar.gz . )
  echo "2.0" > "$w/debian-binary"
  f="$OUT/corepanel_${VER}_all_${var}.ipk"
  ( cd "$w" && $TAR -czf "$f" ./debian-binary ./data.tar.gz ./control.tar.gz )
  echo "==> $f"
done
