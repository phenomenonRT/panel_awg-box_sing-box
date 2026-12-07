#!/bin/sh
# Универсальный пакет: бинарника внутри нет, здесь скачивается подходящий этому роутеру.
# Версия и контрольные суммы вписываются при сборке пакета.
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
VER="@VER@"
BIN="@BIN@"
INIT="@INIT@"
BASE="https://github.com/phenomenonRT/panel_awg-box_sing-box/releases/download/v$VER"
BASE="${COREPANEL_URL:-$BASE}"
[ -z "${COREPANEL_MIRROR:-}" ] || BASE="${COREPANEL_MIRROR%/}/$BASE"
SUMS="
@SUMS@
"

# имя архитектуры пакетов или uname -m → имя нашей сборки
arch_of() {
  case "$1" in
    x86_64*|x64*|amd64*) echo amd64 ;;
    aarch64*|arm64*) echo arm64 ;;
    armv5*|armv6*|arm_arm926*|arm_arm1176*|arm_xscale*|arm_mpcore*) echo armv5 ;;
    armv7*|armv8l|arm_*) echo armv7 ;;
    mips64el*|mips64le*) echo unknown ;;
    mips64*) echo mips64 ;;
    mipsel*) echo mipsle ;;
    mips_*|mipssf*) echo mips ;;
    mips)
      # uname не различает порядок байтов: 1 на little-endian, 256 на big-endian
      if [ "$(printf '\001\000' | od -An -tu2 | tr -d ' ')" = 1 ]; then echo mipsle; else echo mips; fi ;;
    riscv64*) echo riscv64 ;;
    *) echo unknown ;;
  esac
}

# сначала спрашиваем систему пакетов: ядро бывает 64-битным при 32-битных программах
detect_arch() {
  a=$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\).*/\1/p" "${ROOT_ETC:-/etc}/openwrt_release" 2>/dev/null)
  [ -n "$a" ] || a=$(grep -Eo '(mipselsf|mipssf|aarch64|armv7sf|armv5sf|x64)-k[0-9.]+' "${ENTWARE_CONF:-/opt/etc/opkg.conf}" 2>/dev/null | head -n 1)
  [ -n "$a" ] || a=$(uname -m)
  arch_of "$a"
}

fail() {
  echo "corepanel: $*" >&2
  if [ ! -x "$BIN" ] && [ -f /tmp/corepanel.prev ]; then
    cp /tmp/corepanel.prev "$BIN" && chmod 755 "$BIN" && echo "corepanel: оставлена прежняя версия" >&2
    "$INIT" restart
  fi
  rm -f /tmp/corepanel.new "$BIN.new"
  echo "corepanel: после исправления переустановите пакет" >&2
  exit 1
}

ARCH="${COREPANEL_ARCH:-$(detect_arch)}"
want=$(printf '%s\n' "$SUMS" | awk -v n="corepanel-linux-$ARCH" '$2 == n {print $1}')
[ -n "$want" ] || fail "нет сборки для этой архитектуры ($ARCH, uname: $(uname -m))"

echo "corepanel: архитектура $ARCH, скачиваю версию $VER"
url="$BASE/corepanel-linux-$ARCH"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL -o /tmp/corepanel.new "$url" || fail "не удалось скачать $url"
else
  wget -q -O /tmp/corepanel.new "$url" || fail "не удалось скачать $url"
fi
got=$(sha256sum /tmp/corepanel.new)
[ "${got%% *}" = "$want" ] || fail "контрольная сумма не совпала"

mkdir -p "$(dirname "$BIN")"
cp /tmp/corepanel.new "$BIN.new" && chmod 755 "$BIN.new" && mv "$BIN.new" "$BIN" || fail "не удалось записать $BIN (мало места?)"
rm -f /tmp/corepanel.new /tmp/corepanel.prev

@START@
echo "corepanel запущен: http://<адрес-роутера>:8088 (вход без пароля из локальной сети; включить пароль root — раздел «Система»)"
exit 0
