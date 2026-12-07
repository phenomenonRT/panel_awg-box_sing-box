#!/usr/bin/env python3
"""Заполняет шаблоны скриптов пакета. Использование: render.py <версия> <openwrt|entware> <каталог>."""
import hashlib, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(HERE, "..", "..", "dist")
ARCHS = ["mipsle", "mips", "mips64", "armv7", "armv5", "arm64", "amd64", "riscv64"]
VARIANTS = {
    "openwrt": {
        "BIN": "/usr/bin/corepanel",
        "INIT": "/etc/init.d/corepanel",
        "START": "/etc/init.d/corepanel enable\n/etc/init.d/corepanel restart 2>/dev/null",
        "STOP": "/etc/init.d/corepanel stop 2>/dev/null\n/etc/init.d/corepanel disable 2>/dev/null",
    },
    "entware": {
        "BIN": "/opt/sbin/corepanel",
        "INIT": "/opt/etc/init.d/S99corepanel",
        "START": "/opt/etc/init.d/S99corepanel restart",
        "STOP": "/opt/etc/init.d/S99corepanel stop 2>/dev/null",
    },
}


def scripts(ver, variant):
    sums = []
    for a in ARCHS:  # без любой из сборок пакет не собираем: он обещает работать везде
        name = "corepanel-linux-" + a
        with open(os.path.join(DIST, name), "rb") as f:
            sums.append("%s %s" % (hashlib.sha256(f.read()).hexdigest(), name))
    values = dict(VARIANTS[variant], VER=ver, SUMS="\n".join(sums))
    out = {}
    for kind in ("preinst", "postinst", "prerm"):
        with open(os.path.join(HERE, kind + ".sh"), encoding="utf-8") as f:
            text = f.read()
        for k, v in values.items():
            text = text.replace("@%s@" % k, v)
        out[kind] = text
    return out


if __name__ == "__main__":
    for kind, text in scripts(sys.argv[1], sys.argv[2]).items():
        with open(os.path.join(sys.argv[3], kind), "w", encoding="utf-8") as f:
            f.write(text)
