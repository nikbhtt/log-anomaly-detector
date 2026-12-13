import random
from datetime import timedelta

import pytest

from loganomaly import detectors as d
from loganomaly import synth
from loganomaly.geo import GeoTable, Place, haversine_km
from loganomaly.parsers import parse_auth_line, parse_web_line


def auth(lines):
    return sorted((parse_auth_line(x, 2026) for x in lines), key=lambda e: e.ts)


def web(lines):
    return sorted((parse_web_line(x) for x in lines), key=lambda e: e.ts)


@pytest.fixture
def geo(tmp_path):
    p = tmp_path / "geo.csv"
    p.write_text(synth.GEO_CSV)
    return GeoTable.from_csv(p)


# --- brute force -----------------------------------------------------------

def test_bruteforce_burst_is_one_medium_alert():
    events = auth(synth.bruteforce("203.0.113.66", synth.START, 25))
    alerts = d.detect_bruteforce(events, threshold=10)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.entity == "203.0.113.66" and a.count == 25 and a.severity == "medium"
    assert a.detail["invalid_user_attempts"] > 0 and "root" in a.detail["users_tried"]


def test_bruteforce_followed_by_success_is_high():
    events = auth(synth.bruteforce("203.0.113.66", synth.START, 12, then_success_as="asha"))
    (a,) = d.detect_bruteforce(events, threshold=10)
    assert a.severity == "high" and a.detail["compromised_user"] == "asha"


def test_typos_from_real_users_do_not_alert():
    events = auth(synth.normal_auth(random.Random(1), n_days=5))
    assert d.detect_bruteforce(events, threshold=10) == []


def test_slow_guessing_below_window_threshold_is_ignored():
    lines = [synth.syslog(synth.START + timedelta(minutes=10 * i),
                          f"Failed password for root from 203.0.113.4 port {i} ssh2") for i in range(30)]
    assert d.detect_bruteforce(auth(lines), window_s=300, threshold=10) == []


def test_two_separate_bursts_make_two_alerts():
    lines = synth.bruteforce("203.0.113.66", synth.START, 15)
    lines += synth.bruteforce("203.0.113.66", synth.START + timedelta(hours=2), 15)
    assert len(d.detect_bruteforce(auth(lines), threshold=10)) == 2


# --- impossible travel -----------------------------------------------------

def test_haversine_delhi_to_frankfurt_is_about_6100_km():
    km = haversine_km(Place("Delhi", "IN", 28.61, 77.21), Place("Frankfurt", "DE", 50.11, 8.68))
    assert 6000 < km < 6200


def test_impossible_travel_flags_fast_jump(geo):
    events = auth([
        synth.syslog(synth.START, "Accepted publickey for ravi from 192.0.2.140 port 1 ssh2"),
        synth.syslog(synth.START + timedelta(minutes=45), "Accepted publickey for ravi from 198.51.100.9 port 2 ssh2"),
    ])
    (a,) = d.detect_impossible_travel(events, geo)
    assert a.entity == "ravi" and a.detail["to"].startswith("Frankfurt") and a.detail["kmh"] > 900


def test_plausible_travel_and_nearby_jumps_are_not_flagged(geo):
    events = auth([
        # Mumbai -> Frankfurt after 12 hours: a real flight
        synth.syslog(synth.START, "Accepted publickey for ravi from 192.0.2.140 port 1 ssh2"),
        synth.syslog(synth.START + timedelta(hours=12), "Accepted publickey for ravi from 198.51.100.9 port 2 ssh2"),
        # Delhi -> Mumbai is 1,150 km in 2 hours: fast but possible by air
        synth.syslog(synth.START, "Accepted publickey for asha from 192.0.2.10 port 3 ssh2"),
        synth.syslog(synth.START + timedelta(hours=2), "Accepted publickey for asha from 192.0.2.150 port 4 ssh2"),
    ])
    assert d.detect_impossible_travel(events, geo) == []


def test_unknown_ips_are_skipped_not_guessed(geo):
    events = auth([
        synth.syslog(synth.START, "Accepted publickey for ravi from 10.0.0.5 port 1 ssh2"),
        synth.syslog(synth.START + timedelta(minutes=5), "Accepted publickey for ravi from 198.51.100.9 port 2 ssh2"),
    ])
    assert d.detect_impossible_travel(events, geo) == []


# --- web rules -------------------------------------------------------------

def test_scanner_user_agent_is_flagged_and_browsers_are_not():
    rng = random.Random(3)
    events = web(synth.normal_web(rng) + synth.scanner_web("198.51.100.77", synth.START, 30))
    alerts = d.detect_rare_user_agents(events)
    assert [a.entity for a in alerts] == ["Mozilla/5.0 zgrab/0.x"]
    assert alerts[0].severity == "medium" and alerts[0].detail["ips"] == ["198.51.100.77"]


def test_rare_agent_rule_needs_enough_traffic():
    events = web(synth.scanner_web("198.51.100.77", synth.START, 10, ua="odd-agent/1.0"))
    assert d.detect_rare_user_agents(events, min_requests=200) == []


def test_rate_spike_found_at_the_right_minute():
    rng = random.Random(5)
    at = synth.START + timedelta(minutes=80)
    events = web(synth.normal_web(rng) + synth.scanner_web("198.51.100.77", at, 150))
    alerts = d.detect_rate_spikes(events)
    assert len(alerts) == 1
    assert alerts[0].start == at and alerts[0].entity == "198.51.100.77"
    assert alerts[0].detail["z"] >= 4


def test_steady_traffic_has_no_spikes():
    assert d.detect_rate_spikes(web(synth.normal_web(random.Random(9), minutes=180))) == []


def test_isolation_forest_picks_out_the_scanner_ip():
    rng = random.Random(11)
    events = web(synth.normal_web(rng, n_ips=60, minutes=240)
                 + synth.scanner_web("198.51.100.77", synth.START + timedelta(minutes=30), 120,
                                     ua=synth.BROWSERS[0]))
    alerts = d.detect_outlier_ips(events)
    assert "198.51.100.77" in {a.entity for a in alerts}
    assert len(alerts) <= 3  # the model must not flag a big share of normal users
    scanner = next(a for a in alerts if a.entity == "198.51.100.77")
    assert scanner.detail["main_reason"] in d.FEATURES


def test_isolation_forest_needs_enough_ips():
    events = web(synth.normal_web(random.Random(1), n_ips=5))
    assert d.detect_outlier_ips(events, min_ips=20) == []
