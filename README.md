<div align="center">
  <img src="assets/mallow_logo.png"/>
  <img src="https://img.shields.io/badge/language-python-blue?style=flat-square&logo=python">
  <img src="https://img.shields.io/badge/tests-131_passing-brightgreen?style=flat-square">
  <img src="https://img.shields.io/badge/phase-8B-lightgrey?style=flat-square">
  <img src="https://img.shields.io/badge/status-production_ready-ff69b4?style=flat-square">
</div>

A command-line security log analyzer that detects authentication threats using burst detection, exponential decay scoring, password spray detection, distributed attack correlation, and false positive reduction.

**Phase 8B** adds LRU memory bounds (100k IP cap), a parser fix for `ip=` values containing `=`, opt-in audit logging, and 43 new tests covering previously untested modules.

## Installation

**Requirements:** Python 3.9+, no external dependencies.

```bash
git clone https://github.com/hollowwave/tools.git
cd tools/log-analyzer
```

That's it — no `pip install`, no virtualenv required. The tool uses only the standard library.

**Quick start:**

```bash
# Run against the included sample log
python main.py analyze logs/sample.log

# Or watch a live log file
python main.py monitor /var/log/auth.log
```

**Verify your setup:**

```bash
python -m pytest tests/ -q
# Should print: 131 passed
```

## Usage

```bash
# Analyze a log file — prints live alerts + summary + metrics
python main.py analyze logs/sample.log

# Watch a log file continuously (stays alive, processes new lines as they arrive)
python main.py monitor logs/auth.log
python main.py monitor logs/auth.log --from-start   # replay existing content first

# Type log lines manually and see the engine react in real time
python main.py interactive

# Generate the full scenario library (burst, spray, distributed, evasion, normal)
python main.py scenarios

# Generate a single mixed attack log
python main.py simulate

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

# Alert fatigue test — run N events and measure alert rate
python main.py stress
python main.py stress --events 50000

# Export incidents to JSON or text file
python main.py export --format json --output data/export.json
python main.py export --format file --output data/report.txt

# Clear all stored incidents
python main.py reset --confirm
```

## Interactive mode

```bash
python main.py interactive
```

Type log lines directly into the terminal and see the engine react instantly — no files, no scripts, no `echo`. Useful for manually testing attack patterns, validating config changes, or stepping through evasion scenarios one event at a time.

Accepts three input forms:

```
# Full line — explicit timestamp
2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4

# Short form — timestamp auto-filled to now
LOGIN_FAIL user=admin ip=1.2.3.4
LOGIN_SUCCESS user=alice ip=10.0.0.5

# Short form with time offset — simulate gaps without waiting
LOGIN_FAIL user=admin ip=1.2.3.4 +30      ← 30 seconds later
LOGIN_FAIL user=admin ip=1.2.3.4 +3600    ← 1 hour later
LOGIN_FAIL user=admin ip=1.2.3.4 -60      ← rewind 60 seconds
```

Built-in commands:

| Command | Description |
|---------|-------------|
| `status` | Score table for all tracked IPs with severity bar |
| `score <ip>` | Detailed score breakdown and active cooldowns for one IP |
| `reset` | Wipe engine state (keeps saved incidents) |
| `save` | Force save state and incidents to disk now |
| `help` | Show input format reference |
| `quit` / `exit` | Save and exit |

State loads on startup and auto-saves every 30 seconds — same persistence model as `monitor`. Scores carry across sessions and are decay-corrected for elapsed time.

Example session:

```
> LOGIN_FAIL user=admin ip=10.0.0.1
  [ts] 2026-06-15 13:00:00

> LOGIN_FAIL user=admin ip=10.0.0.1 +10
  [ts] 2026-06-15 13:00:10

> LOGIN_FAIL user=admin ip=10.0.0.1 +10
  [ts] 2026-06-15 13:00:20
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
python main.py state                     # inspect what's currently saved
python main.py state --reset --confirm   # wipe and start fresh
```

## Live monitoring

```bash
python main.py monitor logs/auth.log
```

The analyzer stays alive, tailing the file and processing new lines as they arrive. Handles:

- **File not yet created** — waits silently until it appears
- **Log rotation** — detects inode change or file truncation, reopens cleanly
- **Mid-read errors** — recovers and reopens next cycle rather than crashing

State is saved every 30 seconds. A heartbeat prints every 5 minutes so you know the process is alive. `Ctrl-C` saves state and exits cleanly with a session summary.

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

Each channel retries up to 3 times with exponential backoff. If all retries fail, the incident is written to `data/failed_alerts.json` — nothing is silently dropped. Run `python main.py alerts --replay` to retry the queue.

## Detection coverage matrix

```bash
python main.py coverage
```

Prints a full matrix of known attack types, the rule that covers each one, its status (`COVERED` / `PARTIAL` / `MISSING`), and the live threshold values from your current config. Also lists honest gaps so you know exactly what the tool cannot detect.

```
Attack Type                Rule                  Status
──────────────────────────────────────────────────────────────────
Burst Brute Force          burst_detected        ✓ COVERED
Slow Brute Force           high_score (decay)    ✓ COVERED
Password Spray             password_spray        ✓ COVERED
Distributed Attack         distributed_attack    ✓ COVERED
Credential Stuffing        correlated_medium     ~ PARTIAL
Account Enumeration        —                     ✗ MISSING
Botnet / Slow Distributed  —                     ✗ MISSING
```

## Configuration

Edit `config.json` to tune detection without touching code. All values are validated on load — invalid types or out-of-range values fall back to defaults with a clear warning rather than crashing.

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
  "audit_logging": false
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `max_ips` | `100000` | Maximum number of IPs tracked in memory. Oldest (least recently seen) IPs are evicted when the cap is reached. |
| `audit_logging` | `false` | When `true`, prints a `[AUDIT]` line for every rule evaluation — both firing and non-firing — showing exactly why each decision was made. Useful for debugging detection gaps or tuning thresholds. |

## How detection works

Five rules run on every event, evaluated in priority order:

1. **Burst detection** — N+ failures from one IP within `burst_window` seconds → `HIGH` immediately
2. **Password spray** — one IP targeting N+ unique usernames within `spray_window` seconds → `HIGH`
3. **Distributed attack** — N+ IPs failing against the same username within `distributed_window` seconds → `HIGH`
4. **Correlation** — N+ `MEDIUM` incidents from one IP within `corr_window` seconds → escalated to `HIGH`
5. **Decay scoring** — each failure adds 10 points; score decays exponentially over time. Crossing `threshold_high` → `HIGH`, crossing `threshold_medium` → `MEDIUM`

**False positive reduction** — if an IP successfully logs in, failures within the last `fp_success_window` seconds are cleared from its window. A mistyped password followed by a correct login does not accumulate suspicion.

Incidents are deduplicated: the same IP + reason won't re-alert within `alert_cooldown` seconds.

## Known evasion outcomes

Documented by Phase 8A evasion tests:

| Rule | Evasion technique | Result |
|------|------------------|--------|
| Burst detection | One failure every `burst_window + 5` seconds | ✅ Evades burst — decay scoring still catches persistence |
| Password spray | Repeat the same username only | ✅ Evades spray |
| Distributed attack | Each IP targets a different username | ✅ Evades distributed |
| All structural rules | Stay exactly 1 below every threshold | ✅ Evades all three |
| Decay scoring | One failure every ~60 seconds | ❌ Does not evade — score accumulates faster than it decays |

A patient attacker who evades all structural rules will still be caught by decay scoring unless the gap between events exceeds several hours.

## Audit logging

Enable in `config.json` by setting `"audit_logging": true`. Every rule evaluation emits a structured line whether or not it fires:

```
[AUDIT] 2024-01-01 10:00:15 | rule=burst_detected      | ip=10.0.0.1              | 3/3 failures in 30s | Result: HIGH
[AUDIT] 2024-01-01 10:00:15 | rule=burst_detected      | ip=10.0.0.2              | 1/3 failures in 30s | Result: NO ALERT
[AUDIT] 2024-01-01 10:00:15 | rule=password_spray      | ip=10.0.0.2              | 1/3 usernames in 60s | Result: NO ALERT
```

Useful for understanding why an IP wasn't alerted, verifying threshold tuning, or debugging a suspected detection gap. Disabled by default to keep normal output clean.

## Testing

```bash
python -m pytest tests/ -v
```

131 tests across 7 modules. One command, no setup required.

| Module | What it tests |
|--------|--------------|
| `test_parser.py` | Valid lines, malformed inputs, parse error counting, `ip=` split edge cases |
| `test_engine.py` | Every detection rule, evasion, audit logging, LRU eviction |
| `test_storage.py` | Round-trips, corruption recovery, atomic write, backup fallback |
| `test_alerting.py` | Severity filter, channels, retry queue, robustness |
| `test_integration.py` | 100k IP memory attack, alert fatigue, state persistence, evasion docs |
| `test_incidents.py` | Incident creation, deserialization, `explain()` for all reason types |
| `test_config.py` | Validation type/range errors, cross-key enforcement, file loading |

### Performance (Phase 8A baseline)

| Scenario | Result |
|----------|--------|
| 100k unique IPs processed | 4.53 seconds |
| Alert rate — normal traffic (100k events) | 0.00% |
| Alert rate — attack traffic (100k events) | 0.40% |

## Troubleshooting

**No alerts firing on a log file I know has attacks**

Run with `"audit_logging": true` in `config.json` and re-run `python main.py analyze`. The `[AUDIT]` lines will show exactly how many failures each IP has accumulated and why the threshold wasn't crossed. Common causes: thresholds set too high, `event_ttl_hours` too short (events expiring before enough accumulate), or `alert_cooldown` suppressing repeated alerts.

**`python main.py analyze` exits immediately with no output**

The log file exists but may have no parseable lines. Check the log format — each line must match `YYYY-MM-DD HH:MM:SS LOGIN_FAIL user=<name> ip=<address>`. Run `python main.py analyze logs/sample.log` first to confirm the tool works against the bundled sample, then compare your log format.

**Scores are unexpectedly low after a restart**

This is expected. Scores are decay-corrected for the time elapsed since the last save. A score of 80 saved 2 hours ago will restore lower because the attacker's threat naturally decays over time. If you want to inspect the raw saved scores before correction, run `python main.py state`.

**Memory usage growing during long `monitor` runs**

The engine caps tracked IPs at `max_ips` (default 100,000) using LRU eviction. If you're seeing growth beyond that, check that your `config.json` `max_ips` value isn't set unusually high. You can also reduce `event_ttl_hours` to expire events faster.

**`[config] Warning:` messages on startup**

A value in `config.json` failed validation (wrong type, out of range, or `threshold_high <= threshold_medium`). The warning shows the bad value and the default that replaced it. The tool will still run — fix the value in `config.json` to silence the warning.

**Alert delivery failing silently**

Run `python main.py alerts` to see channel status. Failed deliveries are saved to `data/failed_alerts.json` — nothing is dropped. Run `python main.py alerts --replay` to retry. For webhook/Discord/Slack failures, check the URL is correct and the service is reachable. For email, confirm SMTP credentials and that your provider allows app passwords.

**Tests failing after pulling updates**

If you have local state files that conflict: `python main.py state --reset --confirm && python main.py reset --confirm`. Then re-run `pytest`. State files in `data/` are not test inputs and should not affect test results, but merge conflicts in them can cause issues.

## Bugs fixed in Phase 8A

Three production bugs were found and fixed by the test suite:

**Parser — null bytes accepted as valid input.** Lines containing `\x00` were parsed successfully instead of rejected. Fixed: null-byte guard added at the top of `parse_line()`.

**Parser — missing event type defaulted to SUCCESS.** A line with no `LOGIN_FAIL` or `LOGIN_SUCCESS` token was silently classified as a successful login, which could suppress scores via false-positive reduction. Fixed: an explicit event token is now required; the implicit `else → "SUCCESS"` default is removed.

**Engine — spray rule skipped when triggering event has no username.** The spray detection block was guarded by `if user:`, so it was silently skipped whenever the current event had no `user=` field — even if the IP had already targeted multiple usernames in its stored history. Fixed: spray is now evaluated regardless of whether the current event carries a username.

## Bugs fixed in Phase 8B

**Parser — `ip=` values containing `=` were silently truncated.** A log line like `ip=10.0.0.1=tag` would parse the IP as `10.0.0.1` but discard everything after the second `=`. Fixed: `split("=", 1)` now used throughout, preserving the full value.

**Config — several keys missing from `DEFAULTS`.** `spray_min_users`, `distributed_window`, `distributed_min_ips`, `corr_window`, `corr_medium_threshold`, `fp_success_window`, and `fp_success_score_reduction` were not in the `DEFAULTS` dict. This meant that if any of these were set to an invalid value in `config.json`, validation would substitute `None` instead of the real default. Fixed: all keys added to `DEFAULTS`.

## Output formats

```bash
python main.py analyze logs/sample.log --format json
python main.py report --format file --output data/report.txt
```

| Flag | Behaviour |
|------|-----------|
| `--format console` | Human-readable summary (default) |
| `--format json` | Raw JSON — printed or saved to `--output` |
| `--format file` | Human-readable text saved to `--output` |

## Scenario library

Generated by `python main.py scenarios`:

| File | Pattern | What it tests |
|------|---------|---------------|
| `burst_attack.log` | 10 rapid failures | Burst detection |
| `slow_attack.log` | 8 failures over 10 min | Decay scoring |
| `evasion_slow.log` | Failures every 35s (> burst window) | Score accumulation under evasion |
| `password_spray.log` | One IP, many usernames | Spray detection |
| `distributed_attack.log` | Many IPs, one target username | Distributed detection |
| `normal_users.log` | Legit logins with occasional typos | False positive baseline |
| `mixed_environment.log` | All patterns combined | Full engine test |

## Project structure

```
log-analyzer/
├── main.py         # CLI entry point — dispatches all commands
├── engine.py       # detection logic (5 rules + scoring + metrics)
├── parser.py       # parses raw log lines into structured data
├── interactive.py  # REPL for manually typing and testing log lines
├── incidents.py    # incident data structure + explain()
├── storage.py      # saves/loads incidents (atomic writes + backup recovery)
├── state.py        # persistent detection state (scores, cooldowns, history)
├── alerting.py     # multi-channel alert delivery (webhook/discord/slack/email/file)
├── monitor.py      # live file-watching loop
├── report.py       # summary, metrics, explanations, export
├── simulator.py    # scenario library + stress test generator
├── config.json     # tunable detection parameters
│
├── tests/
│   ├── conftest.py          # shared fixtures and helpers
│   ├── test_parser.py
│   ├── test_engine.py
│   ├── test_storage.py
│   ├── test_alerting.py
│   ├── test_integration.py
│   ├── test_incidents.py
│   └── test_config.py
│
├── logs/
│   ├── sample.log
│   ├── simulated.log
│   └── ...                        # generated by 'scenarios' command
│
└── data/
    ├── incidents.json             # created automatically on first run
    ├── incidents.backup.json      # written if main file fails
    ├── engine_state.json          # persistent detection state
    └── failed_alerts.json         # alert delivery failures (replayable)
```

## Log format

```
YYYY-MM-DD HH:MM:SS LOGIN_FAIL user=<name> ip=<address>
YYYY-MM-DD HH:MM:SS LOGIN_SUCCESS user=<name> ip=<address>
```

## Roadmap

- [x] Phase 3 — Clean engine (burst + decay, consistent output)
- [x] Phase 4 — System (modules + storage + incident objects + reports)
- [x] Phase 5 — Tool (CLI + config + output control)
- [x] Phase 6 — Detection engineering (spray, distributed, correlation, FP reduction, metrics, explainability)
- [x] Phase 7 — Operationalization (persistent state, live monitoring, alert delivery, coverage matrix, robustness)
- [x] Phase 8A — Testing infrastructure, bug fixes, evasion documentation, interactive REPL
- [x] Phase 8B — LRU memory bounds, parser hardening, audit logging, coverage gap fill

**v1.0.0 milestone** (in progress)
- [x] sshd / OpenSSH log format support
- [x] IP/CIDR allowlist
- [x] Account enumeration detection
- [ ] Unicode handling
- [ ] FP suppression audit lines
- [ ] Forensic export (audit trail as JSON)
- [ ] Security hardening guide
