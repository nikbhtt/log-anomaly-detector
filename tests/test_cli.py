import json

from loganomaly.alerts import Alert, to_markdown
from loganomaly.cli import _write_demo, main
from loganomaly import synth

import pytest


def test_demo_end_to_end_writes_json_and_markdown(tmp_path):
    out, md = tmp_path / "alerts.json", tmp_path / "summary.md"
    code = main(["--demo", "--json", str(out), "--md", str(md), "--fail-on", "high"])
    assert code == 1  # the demo contains a successful brute force
    data = json.loads(out.read_text())
    rules = {a["rule"] for a in data["alerts"]}
    assert {"ssh-bruteforce", "impossible-travel", "rate-spike", "rare-user-agent", "outlier-ip"} <= rules
    assert data["alerts"][0]["severity"] == "high"  # sorted worst first
    assert "| high | ssh-bruteforce | `203.0.113.66`" in md.read_text()


def test_clean_logs_exit_zero(tmp_path):
    import random
    (tmp_path / "access.log").write_text("\n".join(synth.normal_web(random.Random(2))) + "\n")
    code = main(["--web", str(tmp_path / "access.log"), "--json", str(tmp_path / "a.json"), "--fail-on", "low"])
    assert code == 0
    assert json.loads((tmp_path / "a.json").read_text())["alerts"] == []


def test_needs_an_input():
    assert main([]) == 2


def test_markdown_escapes_pipes_in_user_agents():
    a = Alert("rare-user-agent", "low", "evil|agent", synth.START, synth.START, 1, "x|y")
    md = to_markdown([a])
    assert "`evil\\|agent`" in md and "x\\|y" in md


def test_bad_severity_rejected():
    with pytest.raises(ValueError):
        Alert("r", "critical", "e", synth.START, synth.START, 1, "m")
