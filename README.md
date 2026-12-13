# loganomaly

Find the suspicious parts of your server logs without a SIEM: brute-force bursts, impossible travel, scanners, request floods and clients that behave unlike everyone else. You get a ranked list of alerts, and each one says in plain words why it fired.

![tests](https://github.com/nikbhtt/log-anomaly-detector/actions/workflows/tests.yml/badge.svg)

## The problem

A small team running a few Linux servers and a website rarely has a security operations centre. They do have `/var/log/auth.log` and an Nginx or Apache access log, which contain the signs of most everyday attacks: password guessing, stolen credentials used from another country, vulnerability scanners and scraping floods. Those signs get lost in thousands of normal lines, and generic anomaly scores like "0.83" don't help anyone decide what to do.

## What it does

`loganomaly` reads SSH (`sshd`) syslog lines and combined-format web access logs, and runs five detectors. Each one is simple enough to explain to a non-specialist:

| Rule | What it looks for | Severity |
|---|---|---|
| `ssh-bruteforce` | 10 or more failed SSH logins from one IP within 5 minutes. One alert per burst, listing the usernames tried. | medium, or **high** if the same IP then logs in successfully |
| `impossible-travel` | The same user logging in successfully from two places further apart than an airliner could fly in the time between (over 900 km/h and over 500 km). | high |
| `rare-user-agent` | User agents used for less than 0.5% of requests, empty agents, and known scanner names (sqlmap, nikto, zgrab ...). | low or medium |
| `rate-spike` | Minutes whose request count is far above the previous 30 minutes (rolling z-score ≥ 4). Names the top IPs in that minute. | medium or high |
| `outlier-ip` | IPs whose behaviour (volume, error ratio, 404 ratio, path variety, response size) is isolated by an IsolationForest model. Names the feature that is most unusual. | medium |

Output is a Markdown summary for people and JSON for tools, sorted worst first. `--fail-on high` turns it into a CI or cron gate.

## Quick start

```bash
pip install -r requirements-dev.txt
python -m loganomaly --demo                       # synthetic logs, prints the summary
python -m loganomaly --auth /var/log/auth.log --web /var/log/nginx/access.log \
    --geo examples/geo.csv --year 2026 --json alerts.json --md summary.md --fail-on high
pytest -q                                          # 25 tests
```

Sample output from `--demo` (also in [examples/demo-summary.md](examples/demo-summary.md)):

| Severity | Rule | Entity | Count | What happened |
|---|---|---|---|---|
| high | rate-spike | `198.51.100.77` | 188 | 188 requests in 60s vs baseline 7.9 (z=121.5) |
| high | ssh-bruteforce | `203.0.113.66` | 40 | 40 failed SSH logins in 117s, then a successful login as 'asha' |
| high | impossible-travel | `ravi` | 2 | 'ravi' logged in from Mumbai then Frankfurt (6,564 km in 40 min, ~9,846 km/h) |
| medium | rare-user-agent | `Mozilla/5.0 zgrab/0.x` | 180 | known scanner name: 180 of 1118 requests (16.10%) from 1 IP(s) |

## Design choices

- **Explainable first, ML second.** Four of the five rules are thresholds and statistics an analyst can check by hand. IsolationForest only adds the "something is off about this client" signal, and its alert still names the feature that stood out and its typical value.
- **IsolationForest always finds outliers**, even in clean traffic, because `contamination` is a share, not a test. So an IP also needs an anomaly score of at least 0.7 and 20 or more requests. In 30 runs on clean synthetic traffic this gave 2 false alerts in total, and it caught the hidden scanner in all 30 runs with a normal browser user agent.
- **Brute force is grouped into bursts.** One alert per burst, not one per failed line, and a success right after a burst upgrades it to high, because that is the case that needs a password reset today.
- **Impossible travel never guesses locations.** It uses an offline CSV of `cidr,city,country,lat,lon` that you supply, skips IPs it can't place, and ignores jumps under 500 km, which are usually GeoIP noise.
- **Rate spikes use a trailing baseline.** Each minute is compared with the 30 minutes before it, so a flood can't hide inside its own average, and the standard deviation has a floor so quiet sites don't alert on 3 requests instead of 1.
- **Messy logs are normal.** Lines that don't match are counted and reported ("Parsed web lines: 1118/1120"), never raised.
- **Nothing leaves the machine.** No GeoIP API, no cloud calls.

## Data and scope

All tests and the demo use generated logs. IP addresses come only from the documentation ranges reserved by RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), and users are made up. This is a defensive tool for logs you own. It detects; it does not block or attack anything.

## Project layout

```
loganomaly/parsers.py    sshd and combined-log parsing -> Event
loganomaly/detectors.py  the five rules
loganomaly/geo.py        offline CIDR lookup + haversine distance
loganomaly/alerts.py     Alert, JSON and Markdown output
loganomaly/synth.py      synthetic log generator for tests and the demo
loganomaly/cli.py        command line
tests/                   25 pytest tests
```

## Next

- Windows Security event log (4625/4624) parser
- Per-user baselines (login hours, usual countries)
- Slack or email output for `--fail-on`

MIT licensed.
