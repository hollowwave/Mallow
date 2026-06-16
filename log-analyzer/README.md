█░▄█        █▄░█   ▄▄█▀▀▄▄▄    █▀█▀       █▀█▀        ▄▄█▀▀▄▄▄   ▄▄▄▄           ▄▄▄▄
▐█▌▌▓      ▓▐▐█▌  █■█    ██▌   ▐██▌       ▐██▌       █■█    ██▌  ▐█■▌           ▐██▌
▐█▌▌▐█    █▌▐▐█▌ ▐██▌    █░█   ▐░█▌       ▐░█▌      ▐██▌    █░█  ███▌     ▄█    ▐░██
 █▌▌ ▓▌  ▐▓ ▐▐█  ▐░█▌    ▐▐▄▌  ▐▐▌▌       ▐▐▌▌      ▐░█▌    ▐▐▄▌ █░█▌    ▐▐█▌   ▐▐▄█
 ▓▓▌ ▐▓  ▓▌ ▐▓▓  █▓█▀▀▀▀▀█▐██  ▐███       ▐███      █▓█▌    ▐▐██ █▓█▌    ▐▐█▌   ▐▐██
 █░█  ▓▌▐▓  █░█  ████    ▐▐██  ██▓░▌      ██▓░▌     ████    ▐▐██ ▐███    ▐▐█▌   ▐▐██
 █░█  ▐██▌  █░█  ██▓░    ▐█▀█ ▐██▓░▌     ▐██▓░▌     ▐█▓░    ▐█▀▌ ▐█▓░▌   ▐██▌   ██▀▌
 ███   ██   ███  ██▀░     █░█ ▐██▓░▌   ▌ ▐██▓░▌   ▌  ▐▀░▄    █░   ▐▀░█▄ ▄ ███▄ ▄ █░ 
 ███   ▐▌   ███  ████    ████ ▐▀▀▓█▌ ▄▄█ ▐▀▀▓█▌ ▄▄█    ▀▀▄▄▄▀▀      ▀▀████▀ ▀███▀▀  
■▀▀▀▀      ▀▀▀▀■  ▀▀      ▀    ▀█▀██▀▀▀   ▀█▀██▀▀▀                                  

A command-line security log analyzer that detects authentication threats using burst detection, exponential decay scoring, password spray detection, distributed attack correlation, and false positive reduction.

**Phase 8A** adds a full testing infrastructure, three production bug fixes, documented evasion outcomes, and an interactive REPL for manually testing attack scenarios in real time.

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
  "max_events_per_ip": 10000
}
```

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

## Testing

```bash
python -m pytest tests/ -v
```

88 tests across 5 modules. One command, no setup required.

| Module | What it tests |
|--------|--------------|
| `test_parser.py` | Valid lines, malformed inputs, parse error counting |
| `test_engine.py` | Every detection rule, evasion, audit logging contract |
| `test_storage.py` | Round-trips, corruption recovery, atomic write |
| `test_alerting.py` | Severity filter, channels, retry queue, robustness |
| `test_integration.py` | 100k IP memory attack, alert fatigue, state persistence, evasion docs |

### Performance (Phase 8A baseline)

| Scenario | Result |
|----------|--------|
| 100k unique IPs processed | 4.53 seconds |
| Alert rate — normal traffic (100k events) | 0.00% |
| Alert rate — attack traffic (100k events) | 0.40% |

## Bugs fixed in Phase 8A

Three production bugs were found and fixed by the test suite:

**Parser — null bytes accepted as valid input.** Lines containing `\x00` were parsed successfully instead of rejected. Fixed: null-byte guard added at the top of `parse_line()`.

**Parser — missing event type defaulted to SUCCESS.** A line with no `LOGIN_FAIL` or `LOGIN_SUCCESS` token was silently classified as a successful login, which could suppress scores via false-positive reduction. Fixed: an explicit event token is now required; the implicit `else → "SUCCESS"` default is removed.

**Engine — spray rule skipped when triggering event has no username.** The spray detection block was guarded by `if user:`, so it was silently skipped whenever the current event had no `user=` field — even if the IP had already targeted multiple usernames in its stored history. Fixed: spray is now evaluated regardless of whether the current event carries a username.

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
│   └── test_integration.py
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
- [ ] Phase 8B — Audit logging, state eviction, IP validation, remaining weakness hardening
