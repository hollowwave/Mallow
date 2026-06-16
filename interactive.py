"""
interactive.py — Interactive REPL for manual log line entry
=============================================================
One job: let you type log lines by hand and see the engine react instantly.

Usage (via main.py):
    python main.py interactive

Why this exists:
    monitor.py tails a file — useful for production.
    interactive is for testing attack scenarios manually, one line at a time,
    without having to write a script or echo to a file.

Input formats accepted:
    Full line (explicit timestamp):
        2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4

    Short form (timestamp auto-filled to now):
        LOGIN_FAIL user=admin ip=1.2.3.4
        LOGIN_SUCCESS user=alice ip=10.0.0.5

    Short form with offset (useful for simulating time gaps):
        LOGIN_FAIL user=admin ip=1.2.3.4 +30
        LOGIN_FAIL user=admin ip=1.2.3.4 -60
        (offset is in seconds, applied to the last used timestamp)

Built-in commands (type at the prompt):
    help        — show this reference
    status      — show current scores for all tracked IPs
    score <ip>  — show decay score for a specific IP
    reset       — wipe engine state (keeps saved incidents)
    save        — force save state and incidents now
    quit / exit — save and exit

State:
    Loads persistent state on startup (same as monitor).
    Auto-saves every 30 seconds and on clean exit.
    Incidents are saved to data/incidents.json as usual.
"""

import readline  # noqa: F401  — enables arrow keys and history in input()
import sys
import time
import math
from datetime import datetime, timedelta
from pathlib import Path

import storage
import state as state_mod
from engine import SecurityEngine


# ── constants ─────────────────────────────────────────────────────────────────

PROMPT      = "\n> "
SAVE_EVERY  = 30   # seconds between auto-saves
_DT_FMT     = "%Y-%m-%d %H:%M:%S"
_SHORT_EVENTS = {"LOGIN_FAIL", "LOGIN_SUCCESS"}


# ── public entry point ────────────────────────────────────────────────────────

def run(cfg):
    """
    Start the interactive REPL. Blocks until the user quits or Ctrl-C.
    """
    engine = SecurityEngine(cfg)
    engine.load_state(cfg)

    # Session state
    session = {
        "last_ts":   datetime.now(),   # timestamp used for next short-form line
        "last_save": time.monotonic(),
        "start":     time.monotonic(),
        "lines":     0,
    }

    _print_banner(cfg)

    try:
        _repl(engine, cfg, session)
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        _shutdown(engine, cfg, session)


# ── REPL loop ─────────────────────────────────────────────────────────────────

def _repl(engine, cfg, session):
    while True:
        try:
            raw = input(PROMPT).strip()
        except (KeyboardInterrupt, EOFError):
            raise

        if not raw:
            continue

        # ── built-in commands ─────────────────────────────────────────────────
        low = raw.lower()

        if low in ("quit", "exit", "q"):
            break

        if low == "help":
            _print_help()
            continue

        if low == "status":
            _cmd_status(engine)
            continue

        if low.startswith("score "):
            _cmd_score(engine, raw[6:].strip())
            continue

        if low == "reset":
            _cmd_reset(engine, cfg)
            session["last_ts"] = datetime.now()
            continue

        if low == "save":
            _do_save(engine, cfg)
            session["last_save"] = time.monotonic()
            print("  [saved]")
            continue

        # ── log line input ────────────────────────────────────────────────────
        line, ts = _prepare_line(raw, session)
        if line is None:
            # _prepare_line already printed an error
            continue

        session["last_ts"] = ts
        session["lines"]   += 1

        print(f"  [ts] {ts.strftime(_DT_FMT)}")
        engine.ingest(line, silent=False)

        # Auto-save check
        now = time.monotonic()
        if now - session["last_save"] >= SAVE_EVERY:
            _do_save(engine, cfg)
            session["last_save"] = now


# ── line preparation ──────────────────────────────────────────────────────────

def _prepare_line(raw: str, session: dict):
    """
    Turn user input into a full log line + the datetime it represents.

    Handles three forms:
      1. Full:   "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4"
      2. Short:  "LOGIN_FAIL user=admin ip=1.2.3.4"         → uses last_ts
      3. Offset: "LOGIN_FAIL user=admin ip=1.2.3.4 +30"     → last_ts + 30s
                 "LOGIN_FAIL user=admin ip=1.2.3.4 -60"     → last_ts - 60s

    Returns (full_line_str, datetime) or (None, None) on bad input.
    """
    parts = raw.split()
    if not parts:
        return None, None

    # ── form 1: explicit timestamp ────────────────────────────────────────────
    if len(parts) >= 2:
        try:
            ts = datetime.strptime(f"{parts[0]} {parts[1]}", _DT_FMT)
            return raw, ts
        except ValueError:
            pass  # not a timestamp — fall through to short form

    # ── parse optional offset suffix ─────────────────────────────────────────
    offset_secs = 0
    tail = parts[-1]
    if len(parts) > 1 and tail and tail[0] in ("+", "-"):
        try:
            offset_secs = int(tail)
            parts = parts[:-1]  # strip the offset token
        except ValueError:
            pass  # not an offset — treat as part of the line

    # ── form 2/3: short event ─────────────────────────────────────────────────
    event_token = parts[0].upper()
    if event_token not in _SHORT_EVENTS:
        print(f"  [?] Not a log line or command. "
              f"Expected LOGIN_FAIL / LOGIN_SUCCESS or a full timestamp line.")
        print(f"      Type 'help' for usage.")
        return None, None

    ts = session["last_ts"] + timedelta(seconds=offset_secs)

    # Clamp to "now" if no offset was given and we're building the first line
    if offset_secs == 0 and session["lines"] == 0:
        ts = datetime.now()

    ts_str    = ts.strftime(_DT_FMT)
    full_line = f"{ts_str} {' '.join(parts)}"
    return full_line, ts


# ── built-in command handlers ─────────────────────────────────────────────────

def _cmd_status(engine):
    """Print current score table for all tracked IPs."""
    if not engine._state:
        print("  [status] No IPs tracked yet.")
        return

    now = datetime.now()
    print()
    print(f"  {'IP':<22} {'Score':>8}  {'Last seen':<20}  {'Events':>6}")
    print("  " + "─" * 64)

    rows = []
    for ip, s in engine._state.items():
        raw_score = s["score"]
        last_ts   = s["last_ts"]

        # Apply decay for time since last event
        if last_ts is not None and raw_score > 0:
            hours = (now - last_ts).total_seconds() / 3600
            score = raw_score * math.exp(-0.5 * hours)
        else:
            score = raw_score

        n_events = len(engine._events.get(ip, []))
        rows.append((ip, score, last_ts, n_events))

    rows.sort(key=lambda r: r[1], reverse=True)

    for ip, score, last_ts, n_events in rows:
        last_str = last_ts.strftime(_DT_FMT) if last_ts else "—"
        bar      = _score_bar(score, engine.cfg)
        print(f"  {ip:<22} {score:>8.2f}  {last_str:<20}  {n_events:>6}  {bar}")

    print()
    print(f"  Thresholds → MEDIUM: {engine.cfg.THRESH_MEDIUM}  "
          f"HIGH: {engine.cfg.THRESH_HIGH}")
    print()


def _cmd_score(engine, ip: str):
    """Show detailed score breakdown for one IP."""
    if not ip:
        print("  Usage: score <ip>")
        return

    s = engine._state.get(ip)
    if s is None:
        print(f"  [score] {ip} — not tracked yet.")
        return

    now       = datetime.now()
    raw_score = s["score"]
    last_ts   = s["last_ts"]

    if last_ts and raw_score > 0:
        hours   = (last_ts - now).total_seconds() / 3600  # negative = past
        # decay from last_ts to now
        hours_elapsed = (now - last_ts).total_seconds() / 3600
        current = raw_score * math.exp(-0.5 * hours_elapsed)
    else:
        current = raw_score

    events   = engine._events.get(ip, [])
    fails    = [e for e in events if e[1] == "FAIL"]
    successes = [e for e in events if e[1] == "SUCCESS"]
    cooldowns = engine._last_alert.get(ip, {})

    print()
    print(f"  IP: {ip}")
    print(f"  ─────────────────────────────────────────")
    print(f"  Current score (decay-corrected) : {current:.4f}")
    print(f"  Raw saved score                 : {raw_score:.4f}")
    print(f"  Last event                      : {last_ts.strftime(_DT_FMT) if last_ts else '—'}")
    print(f"  Recent failures (in window)     : {len(fails)}")
    print(f"  Recent successes (in window)    : {len(successes)}")
    print(f"  MEDIUM → HIGH at               : {engine.cfg.THRESH_HIGH}")
    print(f"  LOW → MEDIUM at                : {engine.cfg.THRESH_MEDIUM}")

    if cooldowns:
        print(f"  Active cooldowns:")
        for reason, ts in cooldowns.items():
            remaining = engine.cfg.ALERT_COOLDOWN - (now - ts).total_seconds()
            if remaining > 0:
                print(f"    {reason:<20} — {remaining:.0f}s remaining")
    print()


def _cmd_reset(engine, cfg):
    """Wipe engine in-memory state (does not touch saved incidents)."""
    confirm = input("  Reset engine state? This clears all scores and events. [y/N] ").strip().lower()
    if confirm != "y":
        print("  Cancelled.")
        return

    engine._state.clear()
    engine._events.clear()
    engine._last_alert.clear()
    engine._medium_ts.clear()
    engine._target_events.clear()
    engine.incidents.clear()
    engine.metrics = {k: 0 for k in engine.metrics}
    print("  [reset] Engine state cleared.")


# ── save ──────────────────────────────────────────────────────────────────────

def _do_save(engine, cfg):
    storage.save(engine.incidents, cfg.INCIDENTS_FILE)
    engine.save_state()


def _shutdown(engine, cfg, session):
    print("\n  [interactive] Saving and exiting...")
    _do_save(engine, cfg)
    elapsed = int(time.monotonic() - session["start"])
    m, s    = divmod(elapsed, 60)
    print(f"  [interactive] Session: {m}m {s}s | "
          f"Lines: {session['lines']} | "
          f"Incidents: {len(engine.incidents)}")
    print("  [interactive] Goodbye.")


# ── display helpers ───────────────────────────────────────────────────────────

def _score_bar(score: float, cfg) -> str:
    """Small ASCII bar showing score relative to HIGH threshold."""
    pct   = min(score / cfg.THRESH_HIGH, 1.0)
    filled = int(pct * 10)
    bar   = "█" * filled + "░" * (10 - filled)
    if score >= cfg.THRESH_HIGH:
        label = "HIGH  "
    elif score >= cfg.THRESH_MEDIUM:
        label = "MEDIUM"
    else:
        label = "      "
    return f"[{bar}] {label}"


def _print_banner(cfg):
    print()
    print("  ┌─────────────────────────────────────────────────┐")
    print("  │  Log Analyzer — Interactive Mode                │")
    print("  └─────────────────────────────────────────────────┘")
    print()
    print("  Type log lines to analyze them live. Timestamp is auto-filled.")
    print("  Type 'help' for commands and input formats.")
    print()
    print(f"  Thresholds: MEDIUM={cfg.THRESH_MEDIUM}  HIGH={cfg.THRESH_HIGH}  "
          f"Cooldown={cfg.ALERT_COOLDOWN}s  Burst={cfg.BURST_MIN_FAIL}x/{cfg.BURST_WINDOW}s")
    print()


def _print_help():
    print("""
  ── Input formats ──────────────────────────────────────────────────────

  Full line (explicit timestamp):
    2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4

  Short form (timestamp = last used + 0s):
    LOGIN_FAIL user=admin ip=1.2.3.4
    LOGIN_SUCCESS user=alice ip=10.0.0.5

  Short form with time offset (+ or - seconds from last timestamp):
    LOGIN_FAIL user=admin ip=1.2.3.4 +30      ← 30 seconds later
    LOGIN_FAIL user=admin ip=1.2.3.4 +3600    ← 1 hour later
    LOGIN_FAIL user=admin ip=1.2.3.4 -60      ← 60 seconds earlier

  ── Commands ────────────────────────────────────────────────────────────

  help              show this message
  status            score table for all tracked IPs
  score <ip>        detailed breakdown for one IP
  reset             wipe engine state (keeps saved incidents)
  save              force save state and incidents to disk
  quit / exit       save and exit

  ── Tips ────────────────────────────────────────────────────────────────

  Use +N offsets to simulate time passing without actually waiting:
    LOGIN_FAIL user=admin ip=10.0.0.1
    LOGIN_FAIL user=admin ip=10.0.0.1 +10
    LOGIN_FAIL user=admin ip=10.0.0.1 +10    ← triggers burst at +20s

  Mix IPs to test distributed detection:
    LOGIN_FAIL user=root ip=10.0.0.1
    LOGIN_FAIL user=root ip=10.0.0.2
    LOGIN_FAIL user=root ip=10.0.0.3         ← triggers distributed
""")
