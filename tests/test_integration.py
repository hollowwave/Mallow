"""
test_integration.py — Integration, memory, and alert fatigue tests.

Covers:
  - Memory attack: 100k unique IPs (does it OOM or slow to a crawl?)
  - Alert fatigue: 100k events — are alerts meaningful and rate-controlled?
  - End-to-end: full log file analysis produces correct incident counts
  - State save/load round-trip through the engine
  - Evasion: documented outcomes for each rule
"""

import gc
import os
import sys
import time
import tempfile
import pytest
from datetime import datetime, timedelta
from pathlib import Path

from conftest import make_engine, make_cfg
from engine import SecurityEngine

BASE_TS = datetime(2024, 1, 1, 0, 0, 0)


def ts(offset_seconds: int) -> str:
    return (BASE_TS + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%d %H:%M:%S")


def fail_line(ip: str, user: str, offset: int) -> str:
    return f"{ts(offset)} LOGIN_FAIL user={user} ip={ip}"


def success_line(ip: str, user: str, offset: int) -> str:
    return f"{ts(offset)} LOGIN_SUCCESS user={user} ip={ip}"


# ── memory attack ─────────────────────────────────────────────────────────────

class TestMemoryAttack:
    """
    Phase 8A item 3: 100k unique IPs.
    Questions: memory usage, slowdown, state file size.
    """

    UNIQUE_IPS = 100_000

    def test_100k_unique_ips_does_not_crash(self):
        """Engine must survive 100k unique IPs without OOM or exception."""
        eng = make_engine(alert_cooldown=0)
        for i in range(self.UNIQUE_IPS):
            ip = f"10.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
            eng.ingest(fail_line(ip, "admin", i), silent=True)

        assert eng.metrics["events_processed"] == self.UNIQUE_IPS

    def test_100k_unique_ips_state_file_size(self, tmp_path):
        """State file with 100k IPs should be < 100 MB (sanity check)."""
        eng = make_engine(alert_cooldown=0)
        for i in range(self.UNIQUE_IPS):
            ip = f"10.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
            eng.ingest(fail_line(ip, "admin", i), silent=True)

        state_path = str(tmp_path / "state.json")
        eng.save_state(path=state_path)

        size_mb = Path(state_path).stat().st_size / (1024 * 1024)
        assert size_mb < 100, f"State file is {size_mb:.1f} MB — too large"

    def test_100k_unique_ips_processing_time(self):
        """100k unique IPs should process in under 60 seconds on any modern machine."""
        eng = make_engine(alert_cooldown=0)
        start = time.time()
        for i in range(self.UNIQUE_IPS):
            ip = f"10.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
            eng.ingest(fail_line(ip, "admin", i), silent=True)
        elapsed = time.time() - start

        assert elapsed < 60, f"Processing took {elapsed:.1f}s — too slow"

    def test_per_ip_cap_limits_event_accumulation(self):
        """With a low MAX_EVENTS_PER_IP, no single IP grows without bound."""
        cap = 100
        eng = make_engine(max_events_per_ip=cap, alert_cooldown=0)
        for i in range(cap * 5):
            eng.ingest(fail_line("single.ip", "admin", i), silent=True)

        events = eng._events.get("single.ip", [])
        assert len(events) <= cap, (
            f"IP accumulated {len(events)} events despite cap of {cap}"
        )


# ── alert fatigue ─────────────────────────────────────────────────────────────

class TestAlertFatigue:
    """
    Phase 8A item 5: 100k events — measure alert rate.
    Goal: meaningful alerts, not noise.
    """

    def test_alert_rate_with_normal_traffic(self):
        """
        100k events from 1000 IPs with normal login patterns (occasional failures)
        should produce a low alert rate (< 1%).
        """
        eng = make_engine(alert_cooldown=300)
        n_events = 0
        for ip_idx in range(1000):
            ip = f"192.168.{ip_idx // 256}.{ip_idx % 256}"
            # 99 successes + 1 failure per IP = normal user
            for j in range(99):
                eng.ingest(success_line(ip, "user", n_events), silent=True)
                n_events += 1
            eng.ingest(fail_line(ip, "user", n_events), silent=True)
            n_events += 1

        total_incidents = len(eng.incidents)
        alert_rate = total_incidents / n_events
        assert alert_rate < 0.01, (
            f"Alert rate {alert_rate:.2%} is too high for normal traffic "
            f"({total_incidents} alerts / {n_events} events)"
        )

    def test_alert_rate_with_attack_traffic(self):
        """
        100k events that ARE attacks should produce a high alert rate.
        Validates the engine catches real threats.
        """
        eng = make_engine(
            burst_min_fail=3,
            burst_window=30,
            alert_cooldown=60,
        )
        n_events = 0
        # 100 attackers each firing 1000 rapid failures = 100k events
        for ip_idx in range(100):
            ip = f"10.0.{ip_idx // 256}.{ip_idx % 256}"
            for j in range(1000):
                eng.ingest(fail_line(ip, "admin", n_events), silent=True)
                n_events += 1

        assert len(eng.incidents) > 0, "No incidents detected in pure attack traffic"

    def test_cooldown_prevents_alert_flood(self):
        """
        A single IP spamming failures should not produce one alert per failure.
        Cooldown deduplication must kick in.
        """
        eng = make_engine(
            burst_min_fail=3,
            burst_window=30,
            alert_cooldown=300,  # 5-minute dedup
        )
        for i in range(10_000):
            eng.ingest(fail_line("flood.ip", "admin", i), silent=True)

        incidents = len(eng.incidents)
        # With a 300s cooldown and events at 1s intervals,
        # we expect roughly 1 alert per 300 events for burst = ~33 max
        assert incidents < 100, (
            f"Too many incidents ({incidents}) from single-IP flood — "
            "cooldown not working"
        )

    def test_stress_metrics_accuracy(self):
        """events_processed + parse_errors must equal total lines ingested."""
        eng = make_engine()
        good = [fail_line("1.2.3.4", "admin", i) for i in range(500)]
        bad  = ["JUNK"] * 100
        all_lines = good + bad

        for line in all_lines:
            eng.ingest(line, silent=True)

        assert (eng.metrics["events_processed"] + eng.metrics["parse_errors"]
                == len(all_lines))


# ── state persistence round-trip ──────────────────────────────────────────────

class TestStatePersistence:
    def test_state_survives_save_and_reload(self, tmp_path):
        """Scores saved to disk should be restored (with decay) in a new engine."""
        state_path = str(tmp_path / "state.json")
        # BUG FIX NOTE: Use event_ttl_hours large enough that events written
        # at current wall-clock time survive the TTL prune on state reload.
        # The original test used BASE_TS (2024-01-01) which is months in the
        # past — those events were pruned immediately on reload.
        cfg = make_cfg(event_ttl_hours=24, alert_cooldown=0)

        # Use real wall-clock timestamps so events are not stale on reload
        now = datetime.now()
        eng1 = SecurityEngine(cfg)
        for i in range(3):
            line = (now + timedelta(seconds=i)).strftime("%Y-%m-%d %H:%M:%S") + \
                   " LOGIN_FAIL user=admin ip=persist.ip"
            eng1.ingest(line, silent=True)

        score_before = eng1._state["persist.ip"]["score"]
        assert score_before > 0, "Score should be positive before save"
        eng1.save_state(path=state_path)

        eng2 = SecurityEngine(cfg)
        eng2.load_state(cfg, path=state_path)

        # Score should be positive (decay-corrected, but not zero)
        score_after = eng2._state.get("persist.ip", {}).get("score", 0)
        assert score_after > 0, (
            f"Score was lost after state reload (was {score_before:.2f} before save)"
        )
        # Decay should reduce the score, but floating-point timing between save and
        # load can make score_after marginally *higher* by a rounding epsilon when
        # save and load happen within the same second.  We accept a 1% tolerance.
        assert score_after <= score_before * 1.01, (
            f"Score grew unexpectedly after reload: {score_before:.4f} → {score_after:.4f}"
        )

    def test_decay_correction_on_load(self, tmp_path):
        """A score loaded after 2+ hours should be noticeably lower than saved."""
        import json, math
        from datetime import datetime, timedelta
        import state as state_mod

        state_path = str(tmp_path / "state.json")
        old_time = (datetime.now() - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")

        # Manually write a state with an old timestamp
        fake_state = {
            "saved_at": old_time,
            "scores": {"decay.ip": {"score": 80.0, "last_ts": old_time}},
            "events": {},
            "last_alert": {},
            "medium_ts": {},
            "target_events": {},
        }
        with open(state_path, "w") as f:
            json.dump(fake_state, f)

        cfg = make_cfg()
        from engine import SecurityEngine
        eng = SecurityEngine(cfg)
        eng.load_state(cfg, path=state_path)

        restored_score = eng._state.get("decay.ip", {}).get("score", 0)
        # After 2 hours: 80 * exp(-0.5 * 2) ≈ 29.4
        assert restored_score < 40, (
            f"Decay correction not applied — score is {restored_score:.1f}, expected ~29"
        )


# ── evasion documentation ─────────────────────────────────────────────────────

class TestEvasionOutcomes:
    """
    Phase 8A item 4: Document what evasion techniques work and which don't.
    These tests are descriptive — they record current behaviour, not desired.
    """

    def test_evasion_burst_gap_beyond_window_SUCCEEDS(self):
        """
        Attacker spreads failures beyond BURST_WINDOW.
        Result: BURST does not fire. Score-based detection may still catch it.
        Evasion of burst rule: SUCCESSFUL.
        """
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0)
        # Failures every 35s
        for i in range(5):
            eng.ingest(fail_line("evade.burst", "admin", i * 35), silent=True)

        burst_incidents = [i for i in eng.incidents if i["reason"] == "burst_detected"]
        assert len(burst_incidents) == 0  # burst evaded successfully

    def test_evasion_spray_single_username_SUCCEEDS(self):
        """
        Attacker only targets one username.
        Result: SPRAY does not fire.
        Evasion of spray rule: SUCCESSFUL.
        """
        eng = make_engine(spray_min_users=3, alert_cooldown=0)
        for i in range(20):
            eng.ingest(fail_line("evade.spray", "root", i * 2), silent=True)

        spray_incidents = [i for i in eng.incidents if i["reason"] == "password_spray"]
        assert len(spray_incidents) == 0

    def test_evasion_distributed_different_targets_SUCCEEDS(self):
        """
        Attacker coordinates but each IP hits a different username.
        Result: DISTRIBUTED does not fire.
        Evasion of distributed rule: SUCCESSFUL.
        """
        eng = make_engine(distributed_min_ips=3, alert_cooldown=0)
        for i in range(10):
            ip = f"10.0.0.{i+1}"
            eng.ingest(fail_line(ip, f"user{i}", i * 5), silent=True)

        dist_incidents = [i for i in eng.incidents if i["reason"] == "distributed_attack"]
        assert len(dist_incidents) == 0

    def test_decay_score_catches_slow_evader(self):
        """
        Attacker evades burst by slowing down, but score accumulates.
        Decay scoring should still catch persistent low-rate attackers.
        """
        eng = make_engine(
            burst_min_fail=999,      # disable burst
            spray_min_users=999,
            distributed_min_ips=999,
            threshold_medium=25.0,
            threshold_high=50.0,
            alert_cooldown=0,
        )
        # Slow failures — one every 60 seconds
        for i in range(8):
            eng.ingest(fail_line("slow.evader", "admin", i * 60), silent=True)

        score_incidents = [i for i in eng.incidents
                          if i["reason"] in ("medium_score", "high_score")]
        assert len(score_incidents) >= 1, (
            "Decay scoring failed to catch slow evader after 8 failures"
        )
