"""Turn raw log lines into Event records.

Two formats are supported:

* OpenSSH lines as written by syslog (``/var/log/auth.log`` or ``secure``)
* the Apache/Nginx "combined" access log format

Lines that do not match are counted, never raised, because real log files
always contain noise (cron, sudo, health checks with odd formats ...).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

_SSH = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<what>Failed|Accepted)\s+(?P<method>\S+)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)"
)

_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+\S+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass(frozen=True)
class Event:
    """One normalised log record."""

    ts: datetime
    source: str            # "auth" or "web"
    ip: str
    user: str = ""
    outcome: str = ""      # auth: "fail" or "success"
    method: str = ""
    path: str = ""
    status: int = 0
    size: int = 0
    user_agent: str = ""
    extra: dict = field(default_factory=dict, compare=False, hash=False)


def parse_auth_line(line: str, year: int) -> Event | None:
    """Parse one sshd syslog line. Syslog has no year, so the caller gives it."""
    m = _SSH.match(line.strip())
    if not m:
        return None
    h, mi, s = (int(x) for x in m["time"].split(":"))
    ts = datetime(year, _MONTHS[m["mon"]], int(m["day"]), h, mi, s, tzinfo=timezone.utc)
    return Event(
        ts=ts,
        source="auth",
        ip=m["ip"],
        user=m["user"],
        outcome="success" if m["what"] == "Accepted" else "fail",
        method=m["method"],
        extra={"invalid_user": "invalid user" in line},
    )


def parse_web_line(line: str) -> Event | None:
    """Parse one combined-format access log line."""
    m = _COMBINED.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None
    return Event(
        ts=ts,
        source="web",
        ip=m["ip"],
        method=m["method"],
        path=m["path"],
        status=int(m["status"]),
        size=0 if m["bytes"] == "-" else int(m["bytes"]),
        user_agent=m["ua"] or "",
    )


@dataclass
class ParseStats:
    lines: int = 0
    parsed: int = 0

    @property
    def skipped(self) -> int:
        return self.lines - self.parsed


def iter_events(lines: Iterable[str], kind: str, year: int, stats: ParseStats) -> Iterator[Event]:
    for line in lines:
        if not line.strip():
            continue
        stats.lines += 1
        ev = parse_auth_line(line, year) if kind == "auth" else parse_web_line(line)
        if ev is not None:
            stats.parsed += 1
            yield ev


def read_events(path: str | Path, kind: str, year: int | None = None) -> tuple[list[Event], ParseStats]:
    """Read a whole log file. ``kind`` is "auth" or "web"."""
    if kind not in ("auth", "web"):
        raise ValueError(f"unknown log kind: {kind!r}")
    year = year or datetime.now(timezone.utc).year
    stats = ParseStats()
    with open(path, encoding="utf-8", errors="replace") as fh:
        events = list(iter_events(fh, kind, year, stats))
    events.sort(key=lambda e: e.ts)
    return events, stats
