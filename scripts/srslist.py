#!/usr/bin/env python3
"""Обновляет web/static/data/srslist.json из списка наборов Throne (throneproj/routeprofiles).

Использование: python3 scripts/srslist.py [файл srslist.h]  — без аргумента файл скачивается.
"""
import datetime
import json
import pathlib
import re
import sys
import urllib.request

URL = "https://raw.githubusercontent.com/throneproj/routeprofiles/rule-set/srslist.h"
OUT = pathlib.Path(__file__).resolve().parent.parent / "web/static/data/srslist.json"
NAME = re.compile(r"^[A-Za-z0-9_.@!-]+$")


def main():
    if len(sys.argv) > 1:
        text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        text = urllib.request.urlopen(URL, timeout=60).read().decode("utf-8")
    bases, items = [], []
    for name, url in re.findall(r'\{"([^"]+)",\s*"(https://[^"\s]+\.srs)"\}', text):
        if not NAME.match(name):
            continue
        base, file = url.rsplit("/", 1)
        base += "/"
        if base not in bases:
            bases.append(base)
        # имя файла обычно совпадает с именем набора или отличается приставкой geoip-/geosite-
        items.append([name, bases.index(base), file])
    if len(items) < 100:
        sys.exit("слишком мало наборов — формат файла изменился?")
    OUT.parent.mkdir(exist_ok=True)
    data = {"source": URL, "date": datetime.date.today().isoformat(), "bases": bases, "items": items}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"{len(items)} наборов, {OUT.stat().st_size // 1024} КБ")


main()
