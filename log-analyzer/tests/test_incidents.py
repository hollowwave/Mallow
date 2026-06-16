"""
tests/test_incidents.py — Coverage for incidents.py (Phase 8B gap fill)
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from datetime import datetime
import incidents


# ── helpers ──────────────────────────────────────────────────────────────────

def make_incident(**overrides):
    base = dict(
        ip="1.2.3.4",
        timestamp="2024-01-01 10:00:00",
        severity="HIGH",
        reason="burst_detected",
        score=30.0,
        detail="3 failures in 30s",
    )
    base.update(overrides)
    return base


# ── create ────────────────────────────────────────────────────────────────────

class TestCreate:
    def test_fields_present(self):
        ts = datetime(2024, 1, 1, 10, 0, 0)
        inc = incidents.create("1.2.3.4", ts, "HIGH", "burst_detected", 30.0, "detail")
        assert inc["ip"] == "1.2.3.4"
        assert inc["severity"] == "HIGH"
        assert inc["reason"] == "burst_detected"
        assert inc["score"] == 30.0
        assert inc["detail"] == "detail"
        assert inc["timestamp"] == "2024-01-01 10:00:00"

    def test_score_rounded(self):
        ts = datetime(2024, 1, 1)
        inc = incidents.create("1.2.3.4", ts, "HIGH", "burst_detected", 30.12345)
        assert inc["score"] == 30.12

    def test_detail_defaults_to_empty(self):
        ts = datetime(2024, 1, 1)
        inc = incidents.create("1.2.3.4", ts, "MEDIUM", "medium_score", 10.0)
        assert inc["detail"] == ""


# ── from_dict ─────────────────────────────────────────────────────────────────

class TestFromDict:
    def test_valid_dict_returned_as_is(self):
        d = make_incident()
        result = incidents.from_dict(d)
        assert result is not None
        assert result["ip"] == "1.2.3.4"

    def test_missing_required_field_returns_none(self):
        d = make_incident()
        del d["severity"]
        assert incidents.from_dict(d) is None

    def test_missing_multiple_fields_returns_none(self):
        assert incidents.from_dict({"ip": "1.2.3.4"}) is None

    def test_empty_dict_returns_none(self):
        assert incidents.from_dict({}) is None

    def test_backfills_missing_detail(self):
        d = make_incident()
        del d["detail"]
        result = incidents.from_dict(d)
        assert result is not None
        assert result["detail"] == ""

    def test_existing_detail_preserved(self):
        d = make_incident(detail="existing detail")
        result = incidents.from_dict(d)
        assert result["detail"] == "existing detail"


# ── timestamp_as_dt ───────────────────────────────────────────────────────────

class TestTimestampAsDt:
    def test_parses_correctly(self):
        inc = make_incident(timestamp="2024-06-15 23:59:59")
        dt = incidents.timestamp_as_dt(inc)
        assert dt == datetime(2024, 6, 15, 23, 59, 59)

    def test_returns_datetime_type(self):
        inc = make_incident()
        assert isinstance(incidents.timestamp_as_dt(inc), datetime)


# ── explain ───────────────────────────────────────────────────────────────────

class TestExplain:
    def test_burst_detected(self):
        inc = make_incident(reason="burst_detected", detail="5 failures in 30s")
        out = incidents.explain(inc)
        assert "brute-force" in out
        assert "1.2.3.4" in out
        assert "HIGH" in out

    def test_password_spray(self):
        inc = make_incident(reason="password_spray", detail="10 unique usernames in 60s")
        out = incidents.explain(inc)
        assert "spray" in out.lower() or "usernames" in out

    def test_distributed_attack(self):
        inc = make_incident(reason="distributed_attack", ip="TARGET:admin",
                            detail="5 IPs in 60s")
        out = incidents.explain(inc)
        assert "coordinated" in out or "Multiple" in out

    def test_correlated_medium(self):
        inc = make_incident(reason="correlated_medium", detail="3 MEDIUMs in 600s")
        out = incidents.explain(inc)
        assert "MEDIUM" in out or "escalated" in out

    def test_high_score(self):
        inc = make_incident(reason="high_score", detail="score 55.0 >= threshold 50")
        out = incidents.explain(inc)
        assert "HIGH" in out or "threshold" in out

    def test_medium_score(self):
        inc = make_incident(reason="medium_score", severity="MEDIUM",
                            detail="score 22.0 >= threshold 20")
        out = incidents.explain(inc)
        assert "MEDIUM" in out or "monitoring" in out.lower()

    def test_unknown_reason_fallback(self):
        inc = make_incident(reason="custom_rule_xyz")
        out = incidents.explain(inc)
        assert "custom_rule_xyz" in out

    def test_includes_timestamp(self):
        inc = make_incident(timestamp="2024-01-01 10:00:00")
        out = incidents.explain(inc)
        assert "2024-01-01 10:00:00" in out
