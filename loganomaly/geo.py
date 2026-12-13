"""Offline IP-to-location lookup from a small CSV (cidr,city,country,lat,lon).

No external GeoIP service is called. Bring your own table, for example one
exported from a GeoLite database you are licensed to use.
"""

from __future__ import annotations

import csv
import ipaddress
import math
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Place:
    city: str
    country: str
    lat: float
    lon: float


class GeoTable:
    def __init__(self, rows: list[tuple[str, Place]]):
        nets = [(ipaddress.ip_network(cidr, strict=False), place) for cidr, place in rows]
        # Most specific network wins.
        self._nets = sorted(nets, key=lambda n: n[0].prefixlen, reverse=True)

    @classmethod
    def from_csv(cls, path: str | Path) -> "GeoTable":
        rows = []
        with open(path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                rows.append((r["cidr"], Place(r["city"], r["country"], float(r["lat"]), float(r["lon"]))))
        return cls(rows)

    def lookup(self, ip: str) -> Place | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, place in self._nets:
            if addr.version == net.version and addr in net:
                return place
        return None


def haversine_km(a: Place, b: Place) -> float:
    r = 6371.0
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dp = p2 - p1
    dl = math.radians(b.lon - a.lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))
