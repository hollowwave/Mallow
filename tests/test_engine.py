"""
test_engine.py — Detection rule correctness and evasion tests.

Covers:
  - Burst detection (fires / does not fire)
  - Password spray (fires / evasion)
  - Distributed attack (fires / evasion)
  - Correlation escalation
  - Decay scoring
  - False positive reduction
  - Alert deduplication (cooldown)
  - Evasion: each rule vs an adversary trying to stay below threshold
  - Audit logging (Phase 8A item 6)
"""

import pytest
import io
import sys
from datetime import datetime, timedelta
from conftest import make_engine, make_cfg

import config as config_mod
from engine import SecurityEngine


# ── helpers ───────────────────────────────────────────────────────────────────

BASE_TS = datetime(2024, 1, 1, 10, 0, 0)


def ts(offset_seconds: int) -> str:
    """Return a log-formatted timestamp offset from BASE_TS."""
    return (BASE_TS + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%d %H:%M:%S")


def fail(ip: str, user: str, offset: int) -> str:
    return f"{ts(offset)} LOGIN_FAIL user={user} ip={ip}"


def success(ip: str, user: str, offset: int) -> str:
    return f"{ts(offset)} LOGIN_SUCCESS user={user} ip={ip}"


def ingest_all(engine, lines):
    for line in lines:
        engine.ingest(line, silent=True)


def incidents_with_reason(engine, reason):
    return [i for i in engine.incidents if i["reason"] == reason]


# ── burst detection ───────────────────────────────────────────────────────────

class TestBurstDetection:
    def test_burst_fires_at_threshold(self, fast_engine):
        lines = [fail("1.1.1.1", "admin", i) for i in range(3)]
        ingest_all(fast_engine, lines)
        bursts = incidents_with_reason(fast_engine, "burst_detected")
        assert len(bursts) >= 1

    def test_burst_does_not_fire_below_threshold(self, fast_engine):
        lines = [fail("1.1.1.1", "admin", i * 5) for i in range(2)]
        ingest_all(fast_engine, lines)
        bursts = incidents_with_reason(fast_engine, "burst_detected")
        assert len(bursts) == 0

    def test_burst_severity_is_high(self, fast_engine):
        lines = [fail("1.1.1.1", "admin", i) for i in range(3)]
        ingest_all(fast_engine, lines)
        bursts = incidents_with_reason(fast_engine, "burst_detected")
        assert all(i["severity"] == "HIGH" for i in bursts)

    def test_burst_ip_is_correct(self, fast_engine):
        lines = [fail("9.9.9.9", "admin", i) for i in range(3)]
        ingest_all(fast_engine, lines)
        bursts = incidents_with_reason(fast_engine, "burst_detected")
        assert all(i["ip"] == "9.9.9.9" for i in bursts)

    def test_burst_evasion_fails_if_spread_beyond_window(self, fast_engine):
        """
        Evasion: attacker sends one failure every 35 seconds (> 30s burst window).
        Burst detection should NOT fire.
        Score-based detection may still fire — that's correct behaviour.
        """
        window = fast_engine.cfg.BURST_WINDOW  # 30
        gap = window + 5                        # 35s — just outside window
        lines = [fail("2.2.2.2", "admin", i * gap) for i in range(5)]
        ingest_all(fast_engine, lines)
        bursts = incidents_with_reason(fast_engine, "burst_detected")
        assert len(bursts) == 0, (
            f"Burst fired despite gaps of {gap}s (window={window}s) — evasion succeeded"
        )


# ── password spray ────────────────────────────────────────────────────────────

class TestPasswordSpray:
    def test_spray_fires_at_threshold(self):
        # Use an engine where burst threshold is high enough that 3 failures
        # don't trigger burst first (burst fires at 3, spray also fires at 3,
        # but burst is rule 1 and short-circuits rule 2).
        # Solution: set burst_min_fail=10 so only spray fires.
        eng = make_engine(
            burst_min_fail=10,        # burst won't fire at 3
            burst_window=30,
            spray_min_users=3,
            spray_window=60,
            alert_cooldown=0,
            threshold_medium=999,
            threshold_high=9999,
            distributed_min_ips=999,
            corr_medium_threshold=999,
        )
        users = ["alice", "bob", "carol"]
        lines = [fail("3.3.3.3", u, i * 5) for i, u in enumerate(users)]
        ingest_all(eng, lines)
        sprays = incidents_with_reason(eng, "password_spray")
        assert len(sprays) >= 1

    def test_spray_does_not_fire_below_threshold(self, fast_engine):
        # Only 2 unique users (threshold is 3)
        lines = [
            fail("3.3.3.3", "alice", 0),
            fail("3.3.3.3", "bob", 5),
        ]
        ingest_all(fast_engine, lines)
        sprays = incidents_with_reason(fast_engine, "password_spray")
        assert len(sprays) == 0

    def test_spray_evasion_by_repeat_username(self, fast_engine):
        """
        Evasion: attacker only targets one username repeatedly.
        Spray should not fire — no username diversity.
        """
        lines = [fail("4.4.4.4", "admin", i * 5) for i in range(10)]
        ingest_all(fast_engine, lines)
        sprays = incidents_with_reason(fast_engine, "password_spray")
        assert len(sprays) == 0, "Spray fired despite single-username attack — false positive"

    def test_spray_evasion_by_staying_below_user_threshold(self):
        """
        Evasion: attacker uses exactly (threshold - 1) usernames.
        """
        eng = make_engine(spray_min_users=5, alert_cooldown=0)
        users = ["u1", "u2", "u3", "u4"]  # 4 < 5
        lines = [fail("5.5.5.5", u, i * 5) for i, u in enumerate(users)]
        ingest_all(eng, lines)
        sprays = incidents_with_reason(eng, "password_spray")
        assert len(sprays) == 0


# ── distributed attack ────────────────────────────────────────────────────────

class TestDistributedAttack:
    def test_distributed_fires_at_threshold(self, fast_engine):
        ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        lines = [fail(ip, "root", i * 5) for i, ip in enumerate(ips)]
        ingest_all(fast_engine, lines)
        dist = incidents_with_reason(fast_engine, "distributed_attack")
        assert len(dist) >= 1

    def test_distributed_target_is_username(self, fast_engine):
        ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        lines = [fail(ip, "root", i * 5) for i, ip in enumerate(ips)]
        ingest_all(fast_engine, lines)
        dist = incidents_with_reason(fast_engine, "distributed_attack")
        assert any("root" in i["ip"] or "root" in i.get("detail", "") for i in dist)

    def test_distributed_evasion_different_usernames(self, fast_engine):
        """
        Evasion: each IP targets a different username.
        Distributed detection should NOT fire (requires same target username).
        """
        lines = [
            fail("10.0.0.1", "alice", 0),
            fail("10.0.0.2", "bob", 5),
            fail("10.0.0.3", "carol", 10),
        ]
        ingest_all(fast_engine, lines)
        dist = incidents_with_reason(fast_engine, "distributed_attack")
        assert len(dist) == 0

    def test_distributed_evasion_stay_below_ip_threshold(self):
        """
        Evasion: only (threshold - 1) IPs target the same username.
        """
        eng = make_engine(distributed_min_ips=4, alert_cooldown=0)
        ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]  # 3 < 4
        lines = [fail(ip, "root", i * 5) for i, ip in enumerate(ips)]
        ingest_all(eng, lines)
        dist = incidents_with_reason(eng, "distributed_attack")
        assert len(dist) == 0


# ── correlation escalation ────────────────────────────────────────────────────

class TestCorrelation:
    def test_correlated_medium_escalates_to_high(self):
        """
        Drive an IP to MEDIUM multiple times (via score threshold),
        then verify it escalates to HIGH via correlation.
        """
        # Low thresholds so MEDIUM fires easily; high burst threshold so
        # burst doesn't fire first and short-circuit correlation testing
        eng = make_engine(
            threshold_medium=10.0,
            threshold_high=200.0,    # unreachable via score alone
            burst_min_fail=999,      # disable burst
            spray_min_users=999,     # disable spray
            distributed_min_ips=999, # disable distributed
            corr_medium_threshold=3,
            corr_window=3600,
            alert_cooldown=0,
        )
        # Send batches of failures far apart (so no burst) to accumulate MEDIUMs
        for batch in range(4):
            offset_base = batch * 400  # 400s apart — inside corr_window, outside burst
            eng.ingest(fail("6.6.6.6", "admin", offset_base), silent=True)
            eng.ingest(fail("6.6.6.6", "admin", offset_base + 1), silent=True)

        highs = [i for i in eng.incidents if i["severity"] == "HIGH"]
        assert len(highs) >= 1


# ── decay scoring ─────────────────────────────────────────────────────────────

class TestDecayScoring:
    def test_score_increases_on_failures(self):
        eng = make_engine(burst_min_fail=999, spray_min_users=999,
                          distributed_min_ips=999, alert_cooldown=0)
        eng.ingest(fail("7.7.7.7", "admin", 0), silent=True)
        score_after_1 = eng._state["7.7.7.7"]["score"]
        eng.ingest(fail("7.7.7.7", "admin", 1), silent=True)
        score_after_2 = eng._state["7.7.7.7"]["score"]
        assert score_after_2 > score_after_1

    def test_score_decays_over_time(self):
        eng = make_engine(alert_cooldown=0)
        # Inject a failure then a much-later success to trigger decay
        eng.ingest(fail("8.8.8.8", "admin", 0), silent=True)
        score_t0 = eng._state["8.8.8.8"]["score"]
        # Second event 2 hours later
        eng.ingest(success("8.8.8.8", "admin", 7200), silent=True)
        score_t2h = eng._state["8.8.8.8"]["score"]
        assert score_t2h < score_t0

    def test_success_reduces_score(self):
        eng = make_engine(
            fp_success_score_reduction=5,
            burst_min_fail=999,
            alert_cooldown=0
        )
        eng.ingest(fail("9.9.9.9", "admin", 0), silent=True)
        score_before = eng._state["9.9.9.9"]["score"]
        eng.ingest(success("9.9.9.9", "admin", 1), silent=True)
        score_after = eng._state["9.9.9.9"]["score"]
        assert score_after < score_before


# ── false positive reduction ──────────────────────────────────────────────────

class TestFalsePositiveReduction:
    def test_success_clears_recent_failures(self):
        eng = make_engine(
            fp_success_window=60,
            burst_min_fail=999,
            alert_cooldown=0
        )
        eng.ingest(fail("fp.ip", "alice", 0), silent=True)
        eng.ingest(fail("fp.ip", "alice", 5), silent=True)
        events_before = len(eng._events.get("fp.ip", []))

        eng.ingest(success("fp.ip", "alice", 10), silent=True)
        events_after = len([e for e in eng._events.get("fp.ip", [])
                            if e[1] == "FAIL"])
        assert events_after < events_before

    def test_fp_suppressed_metric_increments(self):
        eng = make_engine(fp_success_window=60, burst_min_fail=999)
        eng.ingest(fail("fp2.ip", "bob", 0), silent=True)
        eng.ingest(success("fp2.ip", "bob", 5), silent=True)
        assert eng.metrics["false_positive_suppressed"] >= 1


# ── alert cooldown deduplication ─────────────────────────────────────────────

class TestAlertCooldown:
    def test_same_reason_deduplicated_within_cooldown(self):
        eng = make_engine(
            burst_min_fail=3,
            burst_window=30,
            alert_cooldown=300,  # 5-minute dedup window
        )
        # Two bursts back-to-back — only first should create an incident
        for i in range(3):
            eng.ingest(fail("cd.ip", "admin", i), silent=True)
        count_after_first_burst = len(incidents_with_reason(eng, "burst_detected"))

        for i in range(3, 6):
            eng.ingest(fail("cd.ip", "admin", i), silent=True)
        count_after_second_burst = len(incidents_with_reason(eng, "burst_detected"))

        assert count_after_first_burst == count_after_second_burst == 1

    def test_incident_fires_again_after_cooldown_expires(self):
        eng = make_engine(
            burst_min_fail=3,
            burst_window=30,
            alert_cooldown=10,   # short cooldown
        )
        # First burst
        for i in range(3):
            eng.ingest(fail("cd2.ip", "admin", i), silent=True)

        # Second burst after cooldown has expired (offset > 10s)
        for i in range(3):
            eng.ingest(fail("cd2.ip", "admin", 20 + i), silent=True)

        bursts = incidents_with_reason(eng, "burst_detected")
        assert len(bursts) == 2


# ── audit logging (Phase 8A item 6) ──────────────────────────────────────────

class TestAuditLogging:
    """
    The audit log must record:
      - Rule fired:    [AUDIT] Rule / IP / Failures / Window / Result: HIGH
      - Rule NOT fired: [AUDIT] Rule / IP / Failures / Required / Result: NO ALERT

    The engine's _evaluate method is the right place for this.
    These tests drive the engine and check that audit output is produced.
    Since audit logging is a Phase 8A addition, we test the interface contract
    as well as the presence of output so the feature can be verified before
    implementation.
    """

    def _capture_audit(self, engine, lines):
        """Run engine with audit output captured to a string."""
        old_stdout = sys.stdout
        sys.stdout = buf = io.StringIO()
        try:
            for line in lines:
                engine.ingest(line, silent=False)
        finally:
            sys.stdout = old_stdout
        return buf.getvalue()

    def test_audit_tag_present_when_rule_fires(self):
        """When burst fires and audit_logging=true, output must contain [AUDIT]."""
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0, audit_logging=True)
        lines = [fail("audit.ip", "admin", i) for i in range(3)]
        output = self._capture_audit(eng, lines)
        assert "[AUDIT]" in output, "No [AUDIT] output produced when burst rule fired"

    def test_audit_disabled_by_default(self):
        """audit_logging defaults to False — no [AUDIT] lines without opt-in."""
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0)
        lines = [fail("quiet2.ip", "admin", i) for i in range(3)]
        output = self._capture_audit(eng, lines)
        assert "[AUDIT]" not in output

    def test_audit_includes_ip(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0, audit_logging=True)
        lines = [fail("11.22.33.44", "admin", i) for i in range(3)]
        output = self._capture_audit(eng, lines)
        assert "11.22.33.44" in output

    def test_audit_includes_severity(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0, audit_logging=True)
        lines = [fail("audit2.ip", "admin", i) for i in range(3)]
        output = self._capture_audit(eng, lines)
        assert "HIGH" in output

    def test_no_alert_logged_when_below_threshold(self):
        """When no rule fires, [AUDIT] lines show Result: NO ALERT."""
        eng = make_engine(
            burst_min_fail=10,
            spray_min_users=10,
            distributed_min_ips=10,
            threshold_medium=999,
            threshold_high=9999,
            alert_cooldown=0,
            audit_logging=True,
        )
        lines = [fail("quiet.ip", "admin", i) for i in range(2)]
        output = self._capture_audit(eng, lines)
        assert "[AUDIT]" in output
        assert "NO ALERT" in output


# ── LRU IP cap (Phase 8B) ─────────────────────────────────────────────────────

class TestLruIpCap:
    """Engine must evict oldest IPs when MAX_IPS is exceeded."""

    def test_ip_count_stays_at_cap(self):
        """With max_ips=10, tracking never exceeds 10 IPs."""
        from conftest import make_engine
        eng = make_engine(max_ips=10, alert_cooldown=0)
        base = datetime(2024, 1, 1)
        for i in range(50):
            ip = f"10.0.0.{i}"
            eng.ingest(f"2024-01-01 00:00:0{i % 10} LOGIN_FAIL user=admin ip={ip}", silent=True)
        assert len(eng._state) <= 10

    def test_evicted_ip_not_in_state(self):
        """The oldest IP is dropped when cap is exceeded."""
        from conftest import make_engine
        eng = make_engine(max_ips=3, alert_cooldown=0)
        for i in range(4):
            eng.ingest(f"2024-01-01 00:00:0{i} LOGIN_FAIL user=admin ip=10.0.0.{i}", silent=True)
        # First IP should have been evicted
        assert "10.0.0.0" not in eng._state

    def test_recent_ip_kept_after_eviction(self):
        """Most recently seen IP survives eviction."""
        from conftest import make_engine
        eng = make_engine(max_ips=3, alert_cooldown=0)
        for i in range(4):
            eng.ingest(f"2024-01-01 00:00:0{i} LOGIN_FAIL user=admin ip=10.0.0.{i}", silent=True)
        assert "10.0.0.3" in eng._state

    def test_events_processed_unaffected_by_eviction(self):
        """Eviction never drops the events_processed count."""
        from conftest import make_engine
        N = 20
        eng = make_engine(max_ips=5, alert_cooldown=0)
        for i in range(N):
            eng.ingest(f"2024-01-01 00:00:{i:02d} LOGIN_FAIL user=admin ip=10.0.0.{i}", silent=True)
        assert eng.metrics["events_processed"] == N


# ── decay overflow (Phase 8B bugfix) ─────────────────────────────────────────

class TestDecayOverflow:
    def test_very_old_last_ts_does_not_crash(self):
        """Decay with a very old last_ts must not raise OverflowError."""
        from conftest import make_engine
        from datetime import datetime, timedelta
        eng = make_engine()
        old_ts = datetime(2000, 1, 1, 0, 0, 0)
        now_ts = datetime(2026, 6, 17, 0, 0, 0)
        # Manually plant a stale score to simulate a loaded state file
        eng._state["1.2.3.4"] = {"score": 50.0, "last_ts": old_ts}
        eng._events["1.2.3.4"] = []
        eng._last_alert["1.2.3.4"] = {}
        # Should not raise
        line = f"{now_ts.strftime('%Y-%m-%d %H:%M:%S')} LOGIN_FAIL user=admin ip=1.2.3.4"
        eng.ingest(line, silent=True)
        # Score should have decayed to ~0 then gained 10 for the FAIL — not crashed
        assert eng._state["1.2.3.4"]["score"] == 10.0


# ── negative hours / clock skew overflow (Phase 9 bugfix) ────────────────────

class TestDecayClockSkew:
    def test_future_last_ts_does_not_overflow(self):
        """A last_ts in the future (clock skew) must not raise OverflowError."""
        from conftest import make_engine
        from datetime import datetime, timedelta
        eng = make_engine()
        future_ts = datetime(2099, 1, 1)
        now_ts = datetime(2024, 1, 1)
        eng._state["1.2.3.4"] = {"score": 20.0, "last_ts": future_ts}
        eng._events["1.2.3.4"] = []
        eng._last_alert["1.2.3.4"] = {}
        line = f"{now_ts.strftime('%Y-%m-%d %H:%M:%S')} LOGIN_FAIL user=admin ip=1.2.3.4"
        eng.ingest(line, silent=True)
        # Score should be 20 (no decay for negative hours) + 10 (FAIL) = 30
        assert eng._state["1.2.3.4"]["score"] == 30.0


# ── allowlist (v1.0.0) ────────────────────────────────────────────────────────

class TestAllowlist:
    def test_allowlisted_ip_not_alerted(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0,
                          allowlist=["1.2.3.4"])
        for i in range(5):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=admin ip=1.2.3.4", silent=True)
        assert len(eng.incidents) == 0

    def test_non_allowlisted_ip_still_alerted(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0,
                          allowlist=["10.0.0.1"])
        for i in range(3):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=admin ip=1.2.3.4", silent=True)
        assert len(eng.incidents) > 0

    def test_cidr_allowlist(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0,
                          allowlist=["10.0.0.0/24"])
        for i in range(5):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=admin ip=10.0.0.55", silent=True)
        assert len(eng.incidents) == 0

    def test_cidr_allowlist_outside_range_still_alerted(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0,
                          allowlist=["10.0.0.0/24"])
        for i in range(3):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=admin ip=10.0.1.1", silent=True)
        assert len(eng.incidents) > 0

    def test_empty_allowlist_does_not_suppress(self):
        eng = make_engine(burst_min_fail=3, burst_window=30, alert_cooldown=0,
                          allowlist=[])
        for i in range(3):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=admin ip=1.2.3.4", silent=True)
        assert len(eng.incidents) > 0


# ── account enumeration (v1.0.0) ─────────────────────────────────────────────

class TestAccountEnumeration:
    def test_enumeration_fires_for_many_unique_users(self):
        eng = make_engine(
            enum_min_users=5, enum_window=300,
            burst_min_fail=999, spray_min_users=999,
            threshold_medium=999, threshold_high=9999,
            alert_cooldown=0
        )
        for i in range(5):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=user{i} ip=1.2.3.4", silent=True)
        reasons = [inc["reason"] for inc in eng.incidents]
        assert "account_enumeration" in reasons

    def test_enumeration_suppressed_after_success(self):
        eng = make_engine(
            enum_min_users=5, enum_window=300,
            burst_min_fail=999, spray_min_users=999,
            threshold_medium=999, threshold_high=9999,
            alert_cooldown=0
        )
        # Success first — IP should not trigger enumeration
        eng.ingest("2024-01-01 10:00:00 LOGIN_SUCCESS user=admin ip=1.2.3.4", silent=True)
        for i in range(5):
            eng.ingest(f"2024-01-01 10:00:0{i+1} LOGIN_FAIL user=user{i} ip=1.2.3.4", silent=True)
        reasons = [inc["reason"] for inc in eng.incidents]
        assert "account_enumeration" not in reasons

    def test_enumeration_severity_is_medium(self):
        eng = make_engine(
            enum_min_users=3, enum_window=300,
            burst_min_fail=999, spray_min_users=999,
            threshold_medium=999, threshold_high=9999,
            alert_cooldown=0
        )
        for i in range(3):
            eng.ingest(f"2024-01-01 10:00:0{i} LOGIN_FAIL user=user{i} ip=1.2.3.4", silent=True)
        enum_incidents = [inc for inc in eng.incidents if inc["reason"] == "account_enumeration"]
        assert all(inc["severity"] == "MEDIUM" for inc in enum_incidents)


# ── FP suppression audit lines (v1.0.0) ──────────────────────────────────────

class TestFpSuppressionAudit:
    def test_fp_suppression_emits_audit_line(self, capsys):
        eng = make_engine(
            fp_success_window=60,
            fp_success_score_reduction=5,
            audit_logging=True,
            burst_min_fail=999,
            threshold_medium=999,
            threshold_high=9999,
            alert_cooldown=0,
        )
        eng.ingest("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4", silent=True)
        eng.ingest("2024-01-01 10:00:05 LOGIN_SUCCESS user=admin ip=1.2.3.4", silent=True)
        out = capsys.readouterr().out
        assert "[AUDIT]" in out
        assert "SUPPRESSED" in out

    def test_fp_suppression_no_audit_when_disabled(self, capsys):
        eng = make_engine(
            fp_success_window=60,
            audit_logging=False,
            burst_min_fail=999,
            threshold_medium=999,
            threshold_high=9999,
            alert_cooldown=0,
        )
        eng.ingest("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4", silent=True)
        eng.ingest("2024-01-01 10:00:05 LOGIN_SUCCESS user=admin ip=1.2.3.4", silent=True)
        out = capsys.readouterr().out
        assert "SUPPRESSED" not in out
