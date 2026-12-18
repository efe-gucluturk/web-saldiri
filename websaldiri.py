#!/usr/bin/env python3
"""websaldiri - Apache/Nginx erişim loglarında yaygın web saldırı izlerini arar (sadece okur, çevrimdışı).

İmzalar: SQL injection, XSS, dizin gezme (path traversal), komut enjeksiyonu, hassas dosya arama
(.env, .git, wp-login...), tarayıcı/araç User-Agent'ları (sqlmap, nikto, nmap...), kaba kuvvet
(aynı IP'den login sayfasına çok POST) ve 404 yığını. Yanıt kodu 2xx ise "BAŞARILI OLMUŞ OLABİLİR" diye işaretler.
Sadece standart kütüphane. Bulgular ipucudur; yanlış alarm olabilir.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote_plus

MAX_BYTES = 500 * 1024 * 1024
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<code>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?')
SIGS = {
    "sqli": re.compile(r"(union(\s|/\*.*?\*/)+select|select(?:\s|/\*.*?\*/)+(?:\*|[\w.,`()]+)(?:\s|/\*.*?\*/)+from(?:\s|/\*.*?\*/)+[\w.`]+|'\s*or\s*'?1'?\s*=\s*'?1|--\s|;\s*drop\s|sleep\(\d|benchmark\(|information_schema|0x[0-9a-f]{8,})", re.I),
    "xss": re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<img[^>]+src|alert\(|document\.cookie)", re.I),
    "traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I),
    "cmd-injection": re.compile(r"(;|\|\||&&|`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b", re.I),
    "log4shell": re.compile(r"\$\{jndi:", re.I),
    "hassas-dosya": re.compile(r"/(\.env|\.git/|\.svn/|\.htpasswd|wp-config|phpinfo|phpmyadmin|backup\.(zip|sql|tar)|id_rsa|\.aws/)", re.I),
}
BAD_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|acunetix|nessus|zgrab|python-requests/2\.[0-9]+ \(scanner\))", re.I)
LOGIN = re.compile(r"/(login|signin|wp-login\.php|admin|xmlrpc\.php)", re.I)


def clean(s: object, n: int = 100) -> str:
    return CTRL.sub("?", str(s))[:n]


def parse(lines) -> list[dict]:
    out = []
    for line in lines:
        m = LINE.match(line)
        if m:
            out.append(m.groupdict())
    return out


def analyze(reqs: list[dict], brute_threshold: int = 10, scan_threshold: int = 15) -> list[dict]:
    alerts: list[dict] = []
    posts: Counter = Counter()
    not_found: Counter = Counter()
    for r in reqs:
        target = unquote_plus(unquote_plus(r["path"]))  # çift kodlamayı da çöz
        ok = r["code"].startswith("2")
        for name, rx in SIGS.items():
            if rx.search(target):
                alerts.append({"tur": name, "ip": r["ip"], "yol": r["path"], "kod": r["code"], "basarili": ok})
        if r.get("ua") and BAD_UA.search(r["ua"]):
            alerts.append({"tur": "saldiri-araci", "ip": r["ip"], "yol": r["ua"], "kod": r["code"], "basarili": False})
        if r["method"] == "POST" and LOGIN.search(r["path"]):
            posts[r["ip"]] += 1
        if r["code"] == "404":
            not_found[r["ip"]] += 1
    for ip, n in posts.items():
        if n >= brute_threshold:
            alerts.append({"tur": "kaba-kuvvet", "ip": ip, "yol": f"{n} login POST", "kod": "-", "basarili": False})
    for ip, n in not_found.items():
        if n >= scan_threshold:
            alerts.append({"tur": "yol-tarama", "ip": ip, "yol": f"{n} adet 404", "kod": "404", "basarili": False})
    return alerts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Web erişim logunda saldırı izleri")
    ap.add_argument("log", type=Path)
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.log.stat().st_size > MAX_BYTES:
            raise ValueError
        with args.log.open(encoding="utf-8", errors="replace") as fh:
            reqs = parse(fh)
    except (OSError, ValueError):
        print("Hata: log okunamadı.", file=sys.stderr)
        return 2
    alerts = analyze(reqs)
    print(f"{len(reqs)} istek okundu.")
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for a in alerts:
        by_ip[a["ip"]].append(a)
    for ip, items in sorted(by_ip.items(), key=lambda kv: -len(kv[1])):
        kinds = Counter(i["tur"] for i in items)
        win = any(i["basarili"] for i in items)
        print(f"{clean(ip, 45)}: " + ", ".join(f"{k}x{v}" for k, v in kinds.most_common())
              + ("  <-- 2xx yanıt var, BAŞARILI OLMUŞ OLABİLİR" if win else ""))
        for i in items[:3]:
            print(f"    [{i['tur']}] {i['kod']} {clean(i['yol'])}")
    if not alerts:
        print("Saldırı izi bulunamadı.")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
