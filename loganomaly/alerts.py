"""Alert record plus JSON and Markdown output."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

SEVERITIES = ("low", "medium", "high")


@dataclass
class Alert:
    rule: str
    severity: str
    entity: str            # the IP, user or user agent the alert is about
    start: datetime
    end: datetime
    count: int
    message: str
    detail: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["start"] = self.start.isoformat()
        d["end"] = self.end.isoformat()
        return d


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda a: (-severity_rank(a.severity), a.start, a.rule, a.entity))


def to_json(alerts: list[Alert], stats: dict | None = None) -> str:
    return json.dumps(
        {"stats": stats or {}, "alerts": [a.to_dict() for a in sort_alerts(alerts)]},
        indent=2,
        default=str,
    )


def to_markdown(alerts: list[Alert], stats: dict | None = None) -> str:
    alerts = sort_alerts(alerts)
    by_sev = Counter(a.severity for a in alerts)
    by_rule = Counter(a.rule for a in alerts)
    out = ["# Log anomaly summary", ""]
    if stats:
        out.append(
            "Parsed "
            + ", ".join(f"{k}: {v}" for k, v in stats.items())
            + "."
        )
        out.append("")
    if not alerts:
        out.append("No alerts.")
        return "\n".join(out) + "\n"
    out.append(
        f"**{len(alerts)} alerts**: "
        + ", ".join(f"{by_sev.get(s, 0)} {s}" for s in reversed(SEVERITIES))
        + "."
    )
    out.append("")
    out.append("| Rule | Alerts |")
    out.append("|---|---|")
    for rule, n in sorted(by_rule.items()):
        out.append(f"| {rule} | {n} |")
    out.append("")
    out.append("| Severity | Rule | Entity | When (UTC) | Count | What happened |")
    out.append("|---|---|---|---|---|---|")
    for a in alerts:
        when = a.start.strftime("%Y-%m-%d %H:%M")
        msg = a.message.replace("|", "\\|")
        ent = a.entity.replace("|", "\\|")
        out.append(f"| {a.severity} | {a.rule} | `{ent}` | {when} | {a.count} | {msg} |")
    return "\n".join(out) + "\n"
