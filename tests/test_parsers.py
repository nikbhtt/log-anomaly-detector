from datetime import datetime, timezone

from loganomaly.parsers import parse_auth_line, parse_web_line, read_events


def test_failed_login_for_invalid_user():
    e = parse_auth_line("Dec  3 10:15:02 web01 sshd[811]: Failed password for invalid user oracle "
                        "from 203.0.113.5 port 50211 ssh2", year=2026)
    assert e.source == "auth" and e.outcome == "fail"
    assert e.user == "oracle" and e.ip == "203.0.113.5"
    assert e.extra["invalid_user"] is True
    assert e.ts == datetime(2026, 12, 3, 10, 15, 2, tzinfo=timezone.utc)


def test_accepted_publickey_login():
    e = parse_auth_line("Dec 13 08:00:00 web01 sshd[9]: Accepted publickey for asha from 192.0.2.10 port 5 ssh2", 2026)
    assert (e.outcome, e.method, e.user) == ("success", "publickey", "asha")


def test_combined_line_is_parsed_and_converted_to_utc():
    line = ('198.51.100.7 - - [01/Dec/2026:15:30:00 +0530] "GET /cart?id=1 HTTP/1.1" 404 162 '
            '"-" "curl/8.5"')
    e = parse_web_line(line)
    assert e.ip == "198.51.100.7" and e.status == 404 and e.size == 162
    assert e.path == "/cart?id=1" and e.user_agent == "curl/8.5"
    assert e.ts == datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)


def test_noise_lines_are_counted_not_raised(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Dec  1 09:00:00 web01 CRON[1]: (root) CMD (run-parts)\n"
        "garbage that is not a log line\n"
        "Dec  1 09:00:05 web01 sshd[2]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
        "\n"
    )
    events, stats = read_events(p, "auth", 2026)
    assert len(events) == 1
    assert (stats.lines, stats.parsed, stats.skipped) == (3, 1, 2)


def test_dash_bytes_and_missing_agent():
    e = parse_web_line('192.0.2.1 - - [01/Dec/2026:10:00:00 +0000] "HEAD / HTTP/1.1" 304 -')
    assert e.size == 0 and e.user_agent == ""
