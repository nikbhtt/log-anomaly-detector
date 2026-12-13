"""The detection rules. Each takes a list of Events and returns Alerts.

Every rule is deliberately simple and explainable: an analyst should be able
to read an alert and see exactly why it fired.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from .alerts import Alert
from .geo import GeoTable, haversine_km
from .parsers import Event


# --------------------------------------------------------------------------
# 1. Brute force: many failed logins from one IP in a short window
# --------------------------------------------------------------------------

def detect_bruteforce(
    events: list[Event],
    window_s: int = 300,
    threshold: int = 10,
    success_grace_s: int = 600,
) -> list[Alert]:
    """Flag IPs with >= ``threshold`` failed SSH logins inside ``window_s``.

    One alert per burst. If the same IP then logs in successfully within
    ``success_grace_s`` of the burst ending, the alert becomes high severity
    because the guessing may have worked.
    """
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == "auth":
            by_ip[e.ip].append(e)

    alerts: list[Alert] = []
    win = timedelta(seconds=window_s)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)
        fails = [e for e in evs if e.outcome == "fail"]
        q: deque[Event] = deque()
        burst: list[Event] | None = None
        bursts: list[list[Event]] = []
        for e in fails:
            q.append(e)
            while q and e.ts - q[0].ts > win:
                q.popleft()
            if burst is not None and e.ts - burst[-1].ts <= win:
                burst.append(e)
            elif len(q) >= threshold:
                burst = list(q)
                bursts.append(burst)
            else:
                burst = None
        for b in bursts:
            end = b[-1].ts
            success = next(
                (e for e in evs if e.outcome == "success"
                 and b[0].ts <= e.ts <= end + timedelta(seconds=success_grace_s)),
                None,
            )
            users = Counter(e.user for e in b)
            invalid = sum(1 for e in b if e.extra.get("invalid_user"))
            msg = f"{len(b)} failed SSH logins in {int((end - b[0].ts).total_seconds())}s"
            if success:
                msg += f", then a successful login as '{success.user}'"
            alerts.append(Alert(
                rule="ssh-bruteforce",
                severity="high" if success else "medium",
                entity=ip,
                start=b[0].ts,
                end=success.ts if success else end,
                count=len(b),
                message=msg,
                detail={
                    "users_tried": dict(users.most_common(10)),
                    "invalid_user_attempts": invalid,
                    "followed_by_success": bool(success),
                    "compromised_user": success.user if success else None,
                },
            ))
    return alerts


# --------------------------------------------------------------------------
# 2. Impossible travel: one user, two successful logins too far apart
# --------------------------------------------------------------------------

def detect_impossible_travel(
    events: list[Event],
    geo: GeoTable,
    max_kmh: float = 900.0,
    min_km: float = 500.0,
) -> list[Alert]:
    """Flag consecutive successful logins whose implied speed beats an airliner.

    ``min_km`` ignores small jumps, which are usually GeoIP inaccuracy.
    IPs missing from the geo table are skipped, never guessed.
    """
    by_user: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == "auth" and e.outcome == "success":
            by_user[e.user].append(e)

    alerts = []
    for user, evs in by_user.items():
        evs.sort(key=lambda e: e.ts)
        located = [(e, geo.lookup(e.ip)) for e in evs]
        located = [(e, p) for e, p in located if p is not None]
        for (e1, p1), (e2, p2) in zip(located, located[1:]):
            km = haversine_km(p1, p2)
            if km < min_km:
                continue
            hours = max((e2.ts - e1.ts).total_seconds() / 3600, 1 / 60)
            speed = km / hours
            if speed > max_kmh:
                alerts.append(Alert(
                    rule="impossible-travel",
                    severity="high",
                    entity=user,
                    start=e1.ts,
                    end=e2.ts,
                    count=2,
                    message=(f"'{user}' logged in from {p1.city} then {p2.city} "
                             f"({km:,.0f} km in {hours * 60:.0f} min, ~{speed:,.0f} km/h)"),
                    detail={"from_ip": e1.ip, "to_ip": e2.ip, "km": round(km, 1),
                            "kmh": round(speed, 1),
                            "from": f"{p1.city}, {p1.country}", "to": f"{p2.city}, {p2.country}"},
                ))
    return alerts


# --------------------------------------------------------------------------
# 3. Rare user agents
# --------------------------------------------------------------------------

SCANNER_HINTS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wpscan")


def detect_rare_user_agents(
    events: list[Event],
    max_share: float = 0.005,
    min_requests: int = 200,
) -> list[Alert]:
    """Flag user agents seen in less than ``max_share`` of web requests.

    Needs at least ``min_requests`` requests overall, otherwise "rare" means
    nothing. Empty agents and known scanner names are flagged at medium.
    """
    web = [e for e in events if e.source == "web"]
    if len(web) < min_requests:
        return []
    counts = Counter(e.user_agent for e in web)
    total = len(web)
    alerts = []
    for ua, n in counts.items():
        lowered = ua.lower()
        scanner = any(h in lowered for h in SCANNER_HINTS)
        empty = ua.strip() in ("", "-")
        if n / total >= max_share and not scanner:
            continue
        hits = [e for e in web if e.user_agent == ua]
        ips = sorted({e.ip for e in hits})
        reason = "known scanner name" if scanner else ("empty user agent" if empty else "rare user agent")
        alerts.append(Alert(
            rule="rare-user-agent",
            severity="medium" if (scanner or empty) else "low",
            entity=ua or "(empty)",
            start=hits[0].ts,
            end=hits[-1].ts,
            count=n,
            message=f"{reason}: {n} of {total} requests ({n / total:.2%}) from {len(ips)} IP(s)",
            detail={"ips": ips[:20], "share": round(n / total, 5), "reason": reason},
        ))
    return alerts


# --------------------------------------------------------------------------
# 4. Request-rate spikes (rolling z-score)
# --------------------------------------------------------------------------

def _bucket(ts: datetime, size_s: int) -> int:
    return int(ts.timestamp()) // size_s


def detect_rate_spikes(
    events: list[Event],
    bucket_s: int = 60,
    history: int = 30,
    z_threshold: float = 4.0,
    min_count: int = 20,
) -> list[Alert]:
    """Flag minutes whose web request count is far above the recent baseline.

    The baseline for each bucket is the mean and standard deviation of the
    previous ``history`` buckets (empty buckets count as zero), so a spike
    never hides inside its own baseline.
    """
    web = [e for e in events if e.source == "web"]
    if not web:
        return []
    counts = Counter(_bucket(e.ts, bucket_s) for e in web)
    first, last = min(counts), max(counts)
    series = [counts.get(b, 0) for b in range(first, last + 1)]

    alerts = []
    for i in range(history, len(series)):
        window = series[i - history:i]
        mean = sum(window) / history
        var = sum((x - mean) ** 2 for x in window) / history
        std = max(math.sqrt(var), 1.0)  # floor stops tiny baselines from screaming
        z = (series[i] - mean) / std
        if z >= z_threshold and series[i] >= min_count:
            b = first + i
            start = datetime.fromtimestamp(b * bucket_s, tz=web[0].ts.tzinfo)
            in_bucket = [e for e in web if _bucket(e.ts, bucket_s) == b]
            top_ips = Counter(e.ip for e in in_bucket).most_common(5)
            alerts.append(Alert(
                rule="rate-spike",
                severity="medium" if z < 2 * z_threshold else "high",
                entity=top_ips[0][0] if top_ips else "*",
                start=start,
                end=start + timedelta(seconds=bucket_s),
                count=series[i],
                message=f"{series[i]} requests in {bucket_s}s vs baseline {mean:.1f} (z={z:.1f})",
                detail={"z": round(z, 2), "baseline_mean": round(mean, 2),
                        "baseline_std": round(std, 2), "top_ips": dict(top_ips)},
            ))
    return alerts


# --------------------------------------------------------------------------
# 5. Outlier IPs (IsolationForest over per-IP behaviour)
# --------------------------------------------------------------------------

FEATURES = ("log_requests", "error_ratio", "not_found_ratio", "distinct_path_ratio", "log_mean_bytes")


@dataclass
class IpProfile:
    ip: str
    requests: int
    values: tuple[float, ...]
    first: datetime
    last: datetime


def ip_profiles(events: list[Event]) -> list[IpProfile]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == "web":
            by_ip[e.ip].append(e)
    profiles = []
    for ip, evs in sorted(by_ip.items()):
        n = len(evs)
        errors = sum(1 for e in evs if e.status >= 400)
        nf = sum(1 for e in evs if e.status == 404)
        paths = len({e.path.split("?")[0] for e in evs})
        mean_bytes = sum(e.size for e in evs) / n
        values = (math.log1p(n), errors / n, nf / n, paths / n, math.log1p(mean_bytes))
        profiles.append(IpProfile(ip, n, values, min(e.ts for e in evs), max(e.ts for e in evs)))
    return profiles


def detect_outlier_ips(
    events: list[Event],
    contamination: float = 0.02,
    min_ips: int = 20,
    min_requests: int = 20,
    min_score: float = 0.7,
    seed: int = 0,
) -> list[Alert]:
    """Score each IP's behaviour with IsolationForest and flag the outliers.

    Only IPs with at least ``min_requests`` requests can be flagged (one-hit
    visitors are always "unusual" and never interesting). IsolationForest
    always labels ``contamination`` of the points as outliers, even in clean
    traffic, so an IP must also reach ``min_score`` (sklearn's score: about 0.5
    is ordinary, close to 1 is very isolated). The alert names the
    feature that is furthest from the median so the result is explainable.
    """
    profiles = ip_profiles(events)
    if len(profiles) < min_ips:
        return []
    import numpy as np
    from sklearn.ensemble import IsolationForest

    X = np.array([p.values for p in profiles], dtype=float)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=seed)
    labels = model.fit_predict(X)
    scores = -model.score_samples(X)

    med = np.median(X, axis=0)
    mad = np.median(np.abs(X - med), axis=0)
    spread = np.where(mad > 1e-9, mad * 1.4826, X.std(axis=0) + 1e-9)

    alerts = []
    for p, label, score, row in zip(profiles, labels, scores, X):
        if label != -1 or p.requests < min_requests or score < min_score:
            continue
        dev = (row - med) / spread
        k = int(np.argmax(np.abs(dev)))
        feats = dict(zip(FEATURES, (round(float(v), 3) for v in row)))
        alerts.append(Alert(
            rule="outlier-ip",
            severity="medium",
            entity=p.ip,
            start=p.first,
            end=p.last,
            count=p.requests,
            message=(f"behaves unlike other clients: {FEATURES[k]}={row[k]:.2f} "
                     f"vs typical {med[k]:.2f} (anomaly score {score:.2f})"),
            detail={"features": feats, "main_reason": FEATURES[k], "score": round(float(score), 3)},
        ))
    return alerts
