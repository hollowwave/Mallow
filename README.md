<div align="center">
  <img src="assets/mallow_logo.png"/>
  <img src="https://img.shields.io/badge/language-python-blue?style=flat-square&logo=python">
  <img src="https://img.shields.io/badge/tests-156_passing-brightgreen?style=flat-square">
  <img src="https://img.shields.io/badge/version-v1.0.0-ff69b4?style=flat-square">
  <img src="https://img.shields.io/badge/status-production_ready-brightgreen?style=flat-square">
</div>

A command-line security log analyzer that detects authentication threats in real time. Supports native and OpenSSH (`sshd`) log formats, persistent decay scoring, multi-channel alerting, and a full forensic audit trail.

## Installation

**Requirements:** Python 3.9+, no external dependencies.

```bash
git clone https://github.com/hollowwave/Mallow.git
cd Mallow
```

No `pip install`, no virtualenv required. The tool uses only the standard library.

**Quick start:**

```bash
python main.py analyze logs/sample.log
```

**Verify your setup:**

```bash
python -m pytest tests/ -q
# Should print: 156 passed
```

## Usage

```bash
# Analyze a log file — prints live alerts + summary + metrics
python main.py analyze logs/sample.log

# Watch a log file continuously
python main.py monitor logs/auth.log
python main.py monitor logs/auth.log --from-start   # replay existing content first

# Type log lines manually and see the engine react in real time
python main.py interactive

# Generate the full scenario library (burst, spray, distributed, evasion, normal)
python main.py scenarios

# Show all stored incidents
python main.py report

# Show incident history for a specific IP
python main.py history 10.0.0.1

# Explain why every alert fired (plain English)
python main.py explain
python main.py explain 10.0.0.1

# Show saved detection state (IP scores, cooldowns, correlation history)
python main.py state
python main.py state --reset --confirm   # wipe detection state

# Show detection coverage matrix
python main.py coverage

# Show alert delivery channel status
python main.py alerts
python main.py alerts --test             # send a test alert to all enabled channels
python main.py alerts --replay           # retry previously failed deliveries

# Alert fatigue test
python main.py stress
python main.py stress --events 50000

# Export incidents
python main.py export --format json  --output data/export.json
python main.py export --format file  --output data/report.txt
python main.py export --format audit --output data/audit.json   # forensic trail

# Clear all stored incidents
python main.py reset --confirm
```

## Log formats

Two formats are supported out of the box:

**Native format:**
```
YYYY-MM-DD HH:MM:SS LOGIN_FAIL user=<name> ip=<address>
YYYY-MM-DD HH:MM:SS LOGIN_SUCCESS user=<name> ip=<address>
```

**OpenSSH / sshd format** (e.g. `/var/log/auth.log`):
```
Jun 17 10:00:00 hostname sshd[1234]: Failed password for admin from 1.2.3.4 port 22 ssh2
Jun 17 10:00:00 hostname sshd[1234]: Failed password for invalid user nobody from 1.2.3.4 port 22 ssh2
Jun 17 10:00:00 hostname sshd[1234]: Accepted password for alice from 10.0.0.5 port 22 ssh2
Jun 17 10:00:00 hostname sshd[1234]: Disconnecting invalid user root 1.2.3.4 port 22: Too many authentication failures
```

The parser detects the format automatically per line.

## How detection works

Six rules run on every event, evaluated in priority order:

1. **Burst detection** — N+ failures from one IP within `burst_window` seconds → `HIGH`
2. **Password spray** — one IP targeting N+ unique usernames within `spray_window` seconds → `HIGH`
3. **Account enumeration** — one IP probing N+ unique usernames with no successful login within `enum_window` seconds → `MEDIUM`
4. **Distributed attack** — N+ IPs failing against the same username within `distributed_window` seconds → `HIGH`
5. **Correlation** — N+ `MEDIUM` incidents from one IP within `corr_window` seconds → escalated to `HIGH`
6. **Decay scoring** — each failure adds 10 points; score decays exponentially over time. Crossing `threshold_high` → `HIGH`, crossing `threshold_medium` → `MEDIUM`

**False positive reduction** — if an IP successfully logs in, failures within the last `fp_success_window` seconds are cleared from its window. A mistyped password followed by a correct login does not accumulate suspicion.

Incidents are deduplicated: the same IP + reason won't re-alert within `alert_cooldown` seconds.

## Interactive mode

```bash
python main.py interactive
```

Type log lines directly into the terminal and see the engine react instantly. Accepts three input forms:

```
# Full line — explicit timestamp
2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4

# Short form — timestamp auto-filled to now
LOGIN_FAIL user=admin ip=1.2.3.4

# Short form with time offset
LOGIN_FAIL user=admin ip=1.2.3.4 +30      ← 30 seconds later
LOGIN_FAIL user=admin ip=1.2.3.4 +3600    ← 1 hour later
LOGIN_FAIL user=admin ip=1.2.3.4 -60      ← rewind 60 seconds
```

Built-in commands:

| Command | Description |
|---------|-------------|
| `status` | Score table for all tracked IPs |
| `score <ip>` | Detailed score breakdown for one IP |
| `reset` | Wipe engine state |
| `save` | Force save state and incidents to disk |
| `help` | Show input format reference |
| `quit` / `exit` | Save and exit |

Example session:

```
> LOGIN_FAIL user=admin ip=10.0.0.1
> LOGIN_FAIL user=admin ip=10.0.0.1 +10
> LOGIN_FAIL user=admin ip=10.0.0.1 +10
[ALERT] HIGH | burst_detected | ip=10.0.0.1 | 3 failures in 30s

> status
  IP                     Score   Last seen             Events
  ──────────────────────────────────────────────────────────
  10.0.0.1               30.04   2026-06-15 13:00:20       3  [██████░░░░] MEDIUM
```

## Persistent state

Detection state survives restarts. IP scores, cooldowns, correlation history, and event windows are saved to `data/engine_state.json` after every `analyze` run and periodically during `monitor` and `interactive` modes.

On restart, scores are **decay-corrected** for elapsed time — a score of 80 saved two hours ago restores as ~29, not 80. An attacker cannot reset their risk score by waiting for the analyzer to restart.

```bash
python main.py state                     # inspect what's saved
python main.py state --reset --confirm   # wipe and start fresh
```

## Live monitoring

```bash
python main.py monitor /var/log/auth.log
```

Stays alive, tailing the file and processing new lines as they arrive. Handles file rotation, truncation, and mid-read errors gracefully. State is saved every 30 seconds. `Ctrl-C` exits cleanly with a session summary.

## Alert delivery

Configure delivery channels in `config.json` under the `"alerts"` key. All channels are disabled by default.

```json
"alerts": {
  "min_severity": "HIGH",
  "discord": { "enabled": true,  "url": "https://discord.com/api/webhooks/..." },
  "slack":   { "enabled": false, "url": "https://hooks.slack.com/services/..." },
  "webhook": { "enabled": false, "url": "https://your-endpoint.example.com" },
  "email": {
    "enabled": false,
    "smtp_host": "smtp.gmail.com", "smtp_port": 587,
    "username": "you@gmail.com",   "password": "your-app-password",
    "from": "you@gmail.com",       "to": ["oncall@yourteam.com"]
  },
  "file": { "enabled": false, "path": "data/alerts.log" }
}
```

Each channel retries up to 3 times with exponential backoff. Failed deliveries are written to `data/failed_alerts.json` — nothing is silently dropped. Run `python main.py alerts --replay` to retry.

## Detection coverage matrix

```bash
python main.py coverage
```

```
Attack Type                Rule                  Status
──────────────────────────────────────────────────────────────────
Burst Brute Force          burst_detected        ✓ COVERED
Slow Brute Force           high_score (decay)    ✓ COVERED
Password Spray             password_spray        ✓ COVERED
Account Enumeration        account_enumeration   ✓ COVERED
Distributed Attack         distributed_attack    ✓ COVERED
Credential Stuffing        correlated_medium     ~ PARTIAL
Botnet / Slow Distributed  —                     ✗ MISSING
```

## Configuration

Edit `config.json` to tune detection without touching code. Invalid values fall back to defaults with a warning rather than crashing.

```json
{
  "burst_window": 30,
  "burst_min_fail": 3,
  "threshold_medium": 25.0,
  "threshold_high": 50.0,
  "event_ttl_hours": 1,
  "alert_cooldown": 60,
  "incidents_file": "data/incidents.json",
  "spray_window": 60,
  "spray_min_users": 3,
  "enum_window": 300,
  "enum_min_users": 10,
  "distributed_window": 60,
  "distributed_min_ips": 3,
  "corr_window": 300,
  "corr_medium_threshold": 3,
  "fp_success_window": 60,
  "fp_success_score_reduction": 5,
  "monitor_poll_interval": 1,
  "monitor_state_save_interval": 30,
  "monitor_heartbeat_interval": 300,
  "max_events_per_ip": 10000,
  "max_ips": 100000,
  "audit_logging": false,
  "allowlist": []
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `max_ips` | `100000` | Maximum IPs tracked in memory. Oldest (least recently seen) are evicted when the cap is reached. |
| `audit_logging` | `false` | When `true`, prints a `[AUDIT]` line for every rule evaluation showing exactly why each decision was made. |
| `allowlist` | `[]` | List of IPs or CIDR ranges to skip entirely. e.g. `["10.0.0.0/8", "192.168.1.5"]` |
| `enum_window` | `300` | Time window in seconds for account enumeration detection. |
| `enum_min_users` | `10` | Unique usernames an IP must probe (with no success) to trigger enumeration. |

## Known evasion outcomes

| Rule | Evasion technique | Result |
|------|------------------|--------|
| Burst detection | One failure every `burst_window + 5` seconds | ✅ Evades burst — decay scoring still catches persistence |
| Password spray | Repeat the same username only | ✅ Evades spray |
| Distributed attack | Each IP targets a different username | ✅ Evades distributed |
| All structural rules | Stay exactly 1 below every threshold | ✅ Evades all three |
| Decay scoring | One failure every ~60 seconds | ❌ Does not evade — score accumulates faster than it decays |

## Audit logging

Set `"audit_logging": true` in `config.json`. Every rule evaluation emits a structured line:

```
[AUDIT] 2024-01-01 10:00:15 | rule=burst_detected      | ip=10.0.0.1  | 3/3 failures in 30s  | Result: HIGH
[AUDIT] 2024-01-01 10:00:15 | rule=burst_detected      | ip=10.0.0.2  | 1/3 failures in 30s  | Result: NO ALERT
[AUDIT] 2024-01-01 10:00:15 | rule=fp_suppression      | ip=10.0.0.3  | 2 failure(s) cleared | Result: SUPPRESSED
```

## Forensic export

```bash
python main.py export --format audit --output data/audit.json
```

Produces a structured JSON file with metadata, severity counts, metrics, and every incident enriched with its plain-English explanation. Suitable for archiving, compliance review, or feeding into a SIEM.

## Testing

```bash
python -m pytest tests/ -v
```

156 tests across 7 modules. One command, no setup required.

| Module | What it tests |
|--------|--------------|
| `test_parser.py` | Native + sshd formats, malformed inputs, Unicode, split bug regression |
| `test_engine.py` | Every detection rule, allowlist, account enumeration, audit logging, LRU eviction |
| `test_storage.py` | Round-trips, corruption recovery, atomic write, backup fallback |
| `test_alerting.py` | Severity filter, channels, retry queue, robustness |
| `test_integration.py` | 100k IP memory attack, alert fatigue, state persistence, evasion docs |
| `test_incidents.py` | Incident creation, deserialization, `explain()` for all reason types |
| `test_config.py` | Validation type/range errors, cross-key enforcement, file loading |

### Performance baseline

| Scenario | Result |
|----------|--------|
| 100k unique IPs processed | 4.53 seconds |
| Alert rate — normal traffic (100k events) | 0.00% |
| Alert rate — attack traffic (100k events) | 0.40% |

## Security hardening

**Run as a non-root user**
```bash
useradd -r -s /bin/false mallow
chown -R mallow:mallow /opt/mallow
chmod 750 /opt/mallow/data
```

**Restrict log file permissions**
```bash
usermod -aG adm mallow    # Debian/Ubuntu — adm group reads /var/log/auth.log
chmod 640 /var/log/auth.log
```

**Protect `config.json`** — it contains alert credentials (webhook URLs, SMTP passwords):
```bash
chmod 600 config.json
chown mallow:mallow config.json
```

**Use the allowlist** — add internal scanners, monitoring hosts, and jump boxes:
```json
"allowlist": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
```

**Rotate incidents periodically:**
```bash
# crontab — archive and clear weekly
0 0 * * 0 cp /opt/mallow/data/incidents.json /opt/mallow/data/incidents-$(date +%Y%m%d).json \
  && python /opt/mallow/main.py reset --confirm
```

**Monitor failed alert delivery:**
```bash
python main.py alerts --replay
```

## Troubleshooting

**No alerts firing on a log file I know has attacks**

Enable `"audit_logging": true` and re-run. The `[AUDIT]` lines show exactly how many failures each IP has accumulated and why the threshold wasn't crossed. Common causes: thresholds set too high, `event_ttl_hours` too short, or `alert_cooldown` suppressing repeats.

**`analyze` exits with no output**

The file may have no parseable lines. Run against `logs/sample.log` first to confirm the tool works, then compare your log format to the supported formats above.

**Scores are unexpectedly low after a restart**

Expected — scores decay-correct for elapsed time on load. A score of 80 saved 2 hours ago restores lower because the threat naturally decays. Inspect raw saved scores with `python main.py state`.

**Memory usage growing during long `monitor` runs**

The engine caps tracked IPs at `max_ips` (default 100,000) using LRU eviction. If you're seeing growth, check `max_ips` in `config.json` isn't set unusually high, or reduce `event_ttl_hours`.

**`[config] Warning:` messages on startup**

A value in `config.json` failed validation. The warning shows the bad key and the default that replaced it. Fix the value to silence it — the tool still runs with the fallback.

**Alert delivery failing**

Run `python main.py alerts` to check channel status. Failed deliveries are in `data/failed_alerts.json`. Run `python main.py alerts --replay` to retry.

**Tests failing after pulling updates**

Clear stale state files: `python main.py state --reset --confirm && python main.py reset --confirm`, then re-run `pytest`.

## Project structure

```
Mallow/
├── main.py         # CLI entry point — dispatches all commands
├── engine.py       # detection logic (6 rules + scoring + metrics)
├── parser.py       # parses native and sshd log lines
├── interactive.py  # REPL for manually testing log lines
├── incidents.py    # incident data structure + explain()
├── storage.py      # saves/loads incidents (atomic writes + backup recovery)
├── state.py        # persistent detection state (scores, cooldowns, history)
├── alerting.py     # multi-channel alert delivery (webhook/discord/slack/email/file)
├── monitor.py      # live file-watching loop
├── report.py       # summary, metrics, explanations, export (json/file/audit)
├── simulator.py    # scenario library + stress test generator
├── config.json     # tunable detection parameters
│
├── tests/
│   ├── conftest.py
│   ├── test_parser.py
│   ├── test_engine.py
│   ├── test_storage.py
│   ├── test_alerting.py
│   ├── test_integration.py
│   ├── test_incidents.py
│   └── test_config.py
│
├── logs/
│   └── sample.log           # bundled sample for quick testing
│
└── data/                    # created automatically on first run
    ├── incidents.json
    ├── incidents.backup.json
    ├── engine_state.json
    └── failed_alerts.json
```

## Bugs fixed

**Phase 8A**
- Parser accepted null bytes (`\x00`) as valid input
- Missing event type defaulted silently to `SUCCESS`
- Spray rule skipped when triggering event had no username field

**Phase 8B**
- `ip=` values containing `=` were silently truncated (`split("=", 1)` fix)
- Several config keys missing from `DEFAULTS` — invalid values substituted `None` instead of real defaults
- `KeyError` crash on state load for IPs with scores but no events to restore
- `OverflowError` in decay scoring when `last_ts` was in the future (clock skew)
- Empty `user=` field returned `""` instead of `None`

## Roadmap

- [x] Phase 3 — Clean engine (burst + decay, consistent output)
- [x] Phase 4 — System (modules + storage + incident objects + reports)
- [x] Phase 5 — Tool (CLI + config + output control)
- [x] Phase 6 — Detection engineering (spray, distributed, correlation, FP reduction, metrics, explainability)
- [x] Phase 7 — Operationalization (persistent state, live monitoring, alert delivery, coverage matrix, robustness)
- [x] Phase 8A — Testing infrastructure, bug fixes, evasion documentation, interactive REPL
- [x] Phase 8B — LRU memory bounds, parser hardening, audit logging, coverage gap fill
- [x] v1.0.0 — sshd format, allowlist, account enumeration, Unicode, forensic export, security hardening guide
