# Log anomaly summary

Parsed auth lines: 52/52, web lines: 1118/1118.

**6 alerts**: 4 high, 2 medium, 0 low.

| Rule | Alerts |
|---|---|
| impossible-travel | 2 |
| outlier-ip | 1 |
| rare-user-agent | 1 |
| rate-spike | 1 |
| ssh-bruteforce | 1 |

| Severity | Rule | Entity | When (UTC) | Count | What happened |
|---|---|---|---|---|---|
| high | rate-spike | `198.51.100.77` | 2026-12-01 10:30 | 188 | 188 requests in 60s vs baseline 7.9 (z=121.5) |
| high | ssh-bruteforce | `203.0.113.66` | 2026-12-01 12:00 | 40 | 40 failed SSH logins in 117s, then a successful login as 'asha' |
| high | impossible-travel | `asha` | 2026-12-01 12:02 | 2 | 'asha' logged in from Sao Paulo then Delhi (14,428 km in 148 min, ~5,829 km/h) |
| high | impossible-travel | `ravi` | 2026-12-01 14:00 | 2 | 'ravi' logged in from Mumbai then Frankfurt (6,564 km in 40 min, ~9,846 km/h) |
| medium | outlier-ip | `198.51.100.77` | 2026-12-01 10:30 | 180 | behaves unlike other clients: log_mean_bytes=5.09 vs typical 8.14 (anomaly score 0.87) |
| medium | rare-user-agent | `Mozilla/5.0 zgrab/0.x` | 2026-12-01 10:30 | 180 | known scanner name: 180 of 1118 requests (16.10%) from 1 IP(s) |
