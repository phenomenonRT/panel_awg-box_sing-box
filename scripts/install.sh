#!/bin/sh
# Установка corepanel на Keenetic (Entware) и OpenWrt одной командой.
#
#   Keenetic / OpenWrt, из интернета (последний релиз):
#     curl -fsSL https://raw.githubusercontent.com/phenomenonRT/panel_awg-box_sing-box/main/scripts/install.sh | sh
#     wget -qO- https://raw.githubusercontent.com/phenomenonRT/panel_awg-box_sing-box/main/scripts/install.sh | sh
#
#   из локального файла (без интернета на роутере):
#     sh install.sh /tmp/corepanel-linux-mipsle
#
# Переменные окружения:
#   COREPANEL_VERSION=0.1.82      — конкретная версия вместо последней
#   COREPANEL_MIRROR=https://зеркало/   — префикс для всех ссылок GitHub
#   COREPANEL_BASE_URL=https://хост/каталог — каталог со сборками corepanel-linux-<arch> и SHA256SUMS.txt
#   COREPANEL_ARCH=mipsle         — не определять архитектуру, взять эту
#   COREPANEL_PORT=8088           — только для подсказки в конце
set -eu

REPO="phenomenonRT/panel_awg-box_sing-box"
TMP="${TMPDIR:-/tmp}/corepanel-install.$$"
trap 'rm -rf "$TMP"' EXIT INT TERM
mkdir -p "$TMP"

say() { echo "corepanel: $*"; }
die() { echo "corepanel: $*" >&2; exit 1; }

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
  a=""
  if [ -f /etc/openwrt_release ]; then
    a=$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\).*/\1/p" /etc/openwrt_release 2>/dev/null)
  fi
  [ -n "$a" ] || a=$(grep -Eo '(mipselsf|mipssf|aarch64|armv7sf|armv5sf|x64)-k[0-9.]+' "${ENTWARE_CONF:-/opt/etc/opkg.conf}" 2>/dev/null | head -n 1 || true)
  [ -n "$a" ] || a=$(uname -m)
  arch_of "$a"
}

# ---- система ----
if [ -f /etc/openwrt_release ]; then
  PLAT=openwrt; BIN=/usr/bin/corepanel; INIT=/etc/init.d/corepanel
elif [ -x /bin/ndmc ] || [ -x /opt/bin/ndmc ] || [ -d /etc/ndm ] || [ -d /opt/etc/init.d ]; then
  PLAT=keenetic; BIN=/opt/sbin/corepanel; INIT=/opt/etc/init.d/S99corepanel
else
  die "не удалось определить систему (нужны OpenWrt или Keenetic с Entware)"
fi
say "система: $PLAT"
if [ "$PLAT" = keenetic ] && [ ! -d /opt/etc/init.d ]; then
  die "не найден Entware (/opt). Включите компонент «Пакеты OPKG» и установите Entware на USB-накопитель: https://github.com/Entware/Entware/wiki/Install-on-Keenetic"
fi
[ "$(id -u)" = 0 ] || die "запустите от root"

# ---- чем скачивать ----
fetch() { # fetch URL FILE
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}

ensure_downloader() {
  command -v curl >/dev/null 2>&1 && return 0
  # у busybox-wget на Keenetic часто нет https; в Entware ставится curl
  if [ "$PLAT" = keenetic ] && command -v opkg >/dev/null 2>&1; then
    say "ставлю curl и сертификаты через opkg"
    opkg update >/dev/null 2>&1 || true
    opkg install curl ca-bundle >/dev/null 2>&1 || say "не удалось поставить curl, пробую wget"
  fi
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die "нет ни curl, ни wget"
}

# на Keenetic панели нужны ip-full (правила «oif» для узлов-интерфейсов) и iptables из Entware
ensure_keenetic_deps() {
  [ "$PLAT" = keenetic ] && command -v opkg >/dev/null 2>&1 || return 0
  need=""
  opkg list-installed 2>/dev/null | grep -q '^ip-full ' || need="$need ip-full"
  command -v iptables >/dev/null 2>&1 || need="$need iptables"
  [ -n "$need" ] || return 0
  say "ставлю через opkg:$need"
  opkg update >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  opkg install $need >/dev/null 2>&1 || say "не удалось поставить:$need (панель запустится, но часть возможностей будет недоступна)"
}
ensure_keenetic_deps

SRC="${1:-}"
if [ -n "$SRC" ]; then
  [ -f "$SRC" ] || die "нет файла $SRC"
else
  ARCH="${COREPANEL_ARCH:-$(detect_arch)}"
  [ "$ARCH" != unknown ] || die "неизвестная архитектура: $(uname -m)"
  if [ -n "${COREPANEL_BASE_URL:-}" ]; then
    BASE="${COREPANEL_BASE_URL%/}"
  elif [ -n "${COREPANEL_VERSION:-}" ]; then
    BASE="https://github.com/$REPO/releases/download/v${COREPANEL_VERSION#v}"
  else
    BASE="https://github.com/$REPO/releases/latest/download"
  fi
  if [ -z "${COREPANEL_BASE_URL:-}" ] && [ -n "${COREPANEL_MIRROR:-}" ]; then
    BASE="${COREPANEL_MIRROR%/}/$BASE"
  fi
  NAME="corepanel-linux-$ARCH"
  ensure_downloader
  say "архитектура $ARCH, скачиваю $BASE/$NAME"
  fetch "$BASE/$NAME" "$TMP/$NAME" || die "не удалось скачать $BASE/$NAME (нет интернета или GitHub недоступен? задайте COREPANEL_MIRROR)"
  if fetch "$BASE/SHA256SUMS.txt" "$TMP/SUMS" 2>/dev/null; then
    want=$(awk -v n="$NAME" '$2 == n || $2 == "*" n {print $1}' "$TMP/SUMS")
    if [ -n "$want" ] && command -v sha256sum >/dev/null 2>&1; then
      got=$(sha256sum "$TMP/$NAME" | awk '{print $1}')
      [ "$got" = "$want" ] || die "контрольная сумма не совпала (ожидалась $want, получена $got)"
      say "контрольная сумма совпала"
    else
      say "контрольную сумму сверить не удалось (нет sha256sum или записи в SHA256SUMS.txt)"
    fi
  else
    say "SHA256SUMS.txt не скачался, сумму не проверяю"
  fi
  SRC="$TMP/$NAME"
fi

# ---- установка ----
chmod 755 "$SRC"
"$SRC" version >/dev/null 2>&1 || die "бинарник не запускается — неверная архитектура?"
NEW=$("$SRC" version 2>/dev/null | head -n 1 || true)

UPGRADE=no
if [ -x "$BIN" ]; then
  UPGRADE=yes
  say "найдена установленная версия: $("$BIN" version 2>/dev/null | head -n 1 || echo '?'), заменяю на $NEW"
  [ -x "$INIT" ] && "$INIT" stop >/dev/null 2>&1 || true
  cp "$BIN" "$TMP/prev" 2>/dev/null || true
fi
mkdir -p "$(dirname "$BIN")"
cp "$SRC" "$BIN.new" && chmod 755 "$BIN.new" && mv -f "$BIN.new" "$BIN"

if [ "$PLAT" = openwrt ]; then
cat > "$INIT" <<'EOS'
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
start_service() {
  procd_open_instance
  procd_set_param command /usr/bin/corepanel run
  procd_set_param respawn
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}
EOS
chmod 755 "$INIT"; "$INIT" enable
else
mkdir -p /opt/var/log
cat > "$INIT" <<'EOS'
#!/bin/sh
ENABLED=yes
PROCS=corepanel
ARGS="run"
PREARGS=""
DESC=$PROCS
PATH=/opt/sbin:/opt/bin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
  start)
    [ "$ENABLED" = yes ] || exit 0
    if pidof corepanel >/dev/null 2>&1 || killall -0 corepanel >/dev/null 2>&1; then echo "corepanel уже запущен"; exit 0; fi
    # в busybox на Keenetic может не быть nohup: игнорируем SIGHUP сами
    ( trap '' HUP; if command -v setsid >/dev/null 2>&1; then exec setsid /opt/sbin/corepanel $ARGS; else exec /opt/sbin/corepanel $ARGS; fi ) >/opt/var/log/corepanel.log 2>&1 </dev/null &
    echo "corepanel запущен" ;;
  stop)    killall corepanel 2>/dev/null; echo "corepanel остановлен" ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  *) echo "Использование: $0 {start|stop|restart}"; exit 1 ;;
esac
EOS
chmod 755 "$INIT"
fi

"$INIT" start >/dev/null 2>&1 || true
sleep 2
running() {
  pidof corepanel >/dev/null 2>&1 && return 0
  pgrep -x corepanel >/dev/null 2>&1 && return 0
  killall -0 corepanel >/dev/null 2>&1 && return 0
  ps 2>/dev/null | grep '[c]orepanel run' >/dev/null 2>&1
}
if ! running; then
  echo "--- последние строки лога ---" >&2
  tail -n 15 /opt/var/log/corepanel.log 2>/dev/null >&2 || true
  echo "-----------------------------" >&2
  if [ "$UPGRADE" = yes ] && [ -s "$TMP/prev" ]; then
    say "новая версия не запустилась, возвращаю прежнюю"
    cp "$TMP/prev" "$BIN" && chmod 755 "$BIN" && "$INIT" start >/dev/null 2>&1 || true
  fi
  die "панель не запустилась. Смотрите лог: /opt/var/log/corepanel.log (Keenetic) или logread (OpenWrt)"
fi

IP=$(ip -4 addr show br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n 1 || true)
[ -n "$IP" ] || IP=$(ip -4 addr show br-lan 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n 1 || true)
[ -n "$IP" ] || IP="<адрес-роутера>"
echo
say "готово ($NEW). Панель: http://$IP:${COREPANEL_PORT:-8088}"
say "вход по умолчанию без пароля, только из локальной сети; пароль можно включить в разделе «Система»"
