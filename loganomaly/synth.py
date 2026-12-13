"""Synthetic logs for tests and the demo. Uses documentation-only IP ranges
(RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and made-up users,
so no real person or network appears anywhere."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]
PATHS = ["/", "/products", "/products/42", "/cart", "/login", "/about", "/static/app.js", "/static/site.css"]
START = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)

GEO_CSV = """cidr,city,country,lat,lon
192.0.2.0/25,Delhi,IN,28.61,77.21
192.0.2.128/25,Mumbai,IN,19.08,72.88
198.51.100.0/24,Frankfurt,DE,50.11,8.68
203.0.113.0/24,Sao Paulo,BR,-23.55,-46.63
"""


def syslog(ts: datetime, msg: str) -> str:
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} web01 sshd[{1000 + ts.second}]: {msg}"


def combined(ip: str, ts: datetime, method: str, path: str, status: int, size: int, ua: str) -> str:
    return f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S +0000}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def normal_auth(rng: random.Random, n_days: int = 1) -> list[str]:
    lines = []
    users = {"asha": "192.0.2.10", "ravi": "192.0.2.140", "meera": "192.0.2.20"}
    for d in range(n_days):
        for user, ip in users.items():
            ts = START + timedelta(days=d, minutes=rng.randint(0, 600))
            if rng.random() < 0.3:  # the odd typo
                lines.append(syslog(ts - timedelta(seconds=20), f"Failed password for {user} from {ip} port 52{rng.randint(100, 999)} ssh2"))
            lines.append(syslog(ts, f"Accepted publickey for {user} from {ip} port 52{rng.randint(100, 999)} ssh2"))
    return lines


def bruteforce(ip: str, at: datetime, attempts: int, then_success_as: str | None = None) -> list[str]:
    lines = []
    for i in range(attempts):
        ts = at + timedelta(seconds=3 * i)
        user = ["root", "admin", "test", "oracle"][i % 4]
        invalid = "" if user == "root" else "invalid user "
        lines.append(syslog(ts, f"Failed password for {invalid}{user} from {ip} port 40{i:03d} ssh2"))
    if then_success_as:
        ts = at + timedelta(seconds=3 * attempts + 30)
        lines.append(syslog(ts, f"Accepted password for {then_success_as} from {ip} port 40999 ssh2"))
    return lines


def normal_web(rng: random.Random, n_ips: int = 40, minutes: int = 120, per_min: int = 8) -> list[str]:
    lines = []
    ips = [f"192.0.2.{i + 1}" for i in range(min(n_ips, 120))]
    ip_ua = {ip: BROWSERS[i % len(BROWSERS)] for i, ip in enumerate(ips)}
    for m in range(minutes):
        for _ in range(rng.randint(per_min - 2, per_min + 2)):
            ip = rng.choice(ips)
            ts = START + timedelta(minutes=m, seconds=rng.randint(0, 59))
            path = rng.choice(PATHS)
            status = 200 if rng.random() > 0.02 else 404
            lines.append(combined(ip, ts, "GET", path, status, rng.randint(800, 6000), ip_ua[ip]))
    return lines


def scanner_web(ip: str, at: datetime, n: int, ua: str = "Mozilla/5.0 zgrab/0.x") -> list[str]:
    probes = ["/.env", "/wp-login.php", "/phpmyadmin/", "/.git/config", "/admin", "/backup.zip", "/config.php"]
    return [
        combined(ip, at + timedelta(seconds=i % 50), "GET", f"{probes[i % len(probes)]}?r={i}", 404, 162, ua)
        for i in range(n)
    ]
