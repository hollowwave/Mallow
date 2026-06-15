"""
test_alerting.py — Alerting system tests.

Covers:
  - Severity filter (min_severity gates dispatch)
  - Disabled channels are skipped
  - Failed deliveries are written to failed_alerts.json
  - File channel writes correctly
  - dispatch() never raises on bad config
"""

import json
import os
import pytest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import alerting
from conftest import make_cfg


# ── helpers ───────────────────────────────────────────────────────────────────

def make_incident(sev="HIGH", ip="1.2.3.4", reason="burst_detected"):
    return {
        "ip": ip,
        "timestamp": "2024-01-01 10:00:00",
        "severity": sev,
        "reason": reason,
        "score": 55.0,
        "detail": "test",
    }


def make_cfg_with_alerts(overrides=None):
    """Config with a specific alerts block."""
    alerts = overrides or {}
    return make_cfg(alerts=alerts)


# ── severity filter ───────────────────────────────────────────────────────────

class TestSeverityFilter:
    def test_high_incident_passes_high_filter(self):
        """min_severity=HIGH should let HIGH through."""
        dispatched = []
        cfg = make_cfg_with_alerts({"min_severity": "HIGH", "file": {"enabled": True, "path": "/dev/null"}})
        with patch.object(alerting, "_send_file", side_effect=lambda i, c: dispatched.append(i)):
            alerting.dispatch(make_incident(sev="HIGH"), cfg)
        assert len(dispatched) == 1

    def test_medium_incident_blocked_by_high_filter(self):
        """min_severity=HIGH should block MEDIUM incidents."""
        dispatched = []
        cfg = make_cfg_with_alerts({"min_severity": "HIGH", "file": {"enabled": True, "path": "/dev/null"}})
        with patch.object(alerting, "_send_file", side_effect=lambda i, c: dispatched.append(i)):
            alerting.dispatch(make_incident(sev="MEDIUM"), cfg)
        assert len(dispatched) == 0

    def test_medium_passes_medium_filter(self):
        """min_severity=MEDIUM should let MEDIUM through."""
        dispatched = []
        cfg = make_cfg_with_alerts({"min_severity": "MEDIUM", "file": {"enabled": True, "path": "/dev/null"}})
        with patch.object(alerting, "_send_file", side_effect=lambda i, c: dispatched.append(i)):
            alerting.dispatch(make_incident(sev="MEDIUM"), cfg)
        assert len(dispatched) == 1

    def test_no_alerts_config_is_silent(self):
        """Empty ALERTS config should dispatch nothing without crashing."""
        cfg = make_cfg(alerts={})
        try:
            alerting.dispatch(make_incident(), cfg)
        except Exception as e:
            pytest.fail(f"dispatch raised with empty alerts config: {e}")


# ── disabled channels ─────────────────────────────────────────────────────────

class TestDisabledChannels:
    def test_disabled_channel_not_called(self):
        dispatched = []
        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "file": {"enabled": False, "path": "/dev/null"},
        })
        with patch.object(alerting, "_send_file", side_effect=lambda i, c: dispatched.append(i)):
            alerting.dispatch(make_incident(), cfg)
        assert len(dispatched) == 0

    def test_only_enabled_channels_fire(self):
        file_calls = []
        webhook_calls = []
        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "file":    {"enabled": True,  "path": "/dev/null"},
            "webhook": {"enabled": False, "url": "http://example.com"},
        })
        with patch.object(alerting, "_send_file",    side_effect=lambda i, c: file_calls.append(i)), \
             patch.object(alerting, "_send_webhook", side_effect=lambda i, c: webhook_calls.append(i)):
            alerting.dispatch(make_incident(), cfg)
        assert len(file_calls) == 1
        assert len(webhook_calls) == 0


# ── file channel ──────────────────────────────────────────────────────────────

class TestFileChannel:
    def test_file_channel_writes_alert(self, tmp_path):
        alert_log = str(tmp_path / "alerts.log")
        inc = make_incident(ip="9.9.9.9", sev="HIGH")
        alerting._send_file(inc, {"path": alert_log})
        content = Path(alert_log).read_text()
        assert "9.9.9.9" in content
        assert "HIGH" in content

    def test_file_channel_appends_multiple(self, tmp_path):
        alert_log = str(tmp_path / "alerts.log")
        alerting._send_file(make_incident(ip="1.1.1.1"), {"path": alert_log})
        alerting._send_file(make_incident(ip="2.2.2.2"), {"path": alert_log})
        lines = Path(alert_log).read_text().strip().split("\n")
        assert len(lines) == 2

    def test_file_channel_creates_parent_dirs(self, tmp_path):
        nested = str(tmp_path / "a" / "b" / "alerts.log")
        alerting._send_file(make_incident(), {"path": nested})
        assert Path(nested).exists()


# ── failed alert queue ────────────────────────────────────────────────────────

class TestFailedAlertQueue:
    def test_failed_delivery_saved_to_queue(self, tmp_path, monkeypatch):
        failed_path = str(tmp_path / "failed_alerts.json")
        monkeypatch.setattr(alerting, "FAILED_ALERTS_FILE", failed_path)

        def always_fail(i, c):
            raise RuntimeError("simulated failure")

        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "webhook": {"enabled": True, "url": "http://bad.host"},
        })

        with patch.object(alerting, "_send_webhook", side_effect=always_fail), \
             patch("time.sleep"):  # skip retry delays
            alerting.dispatch(make_incident(), cfg)

        assert Path(failed_path).exists()
        with open(failed_path) as f:
            failed = json.load(f)
        assert len(failed) >= 1
        assert failed[0]["channel"] == "webhook"

    def test_successful_delivery_not_queued(self, tmp_path, monkeypatch):
        failed_path = str(tmp_path / "failed_alerts.json")
        monkeypatch.setattr(alerting, "FAILED_ALERTS_FILE", failed_path)

        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "file": {"enabled": True, "path": str(tmp_path / "alerts.log")},
        })
        alerting.dispatch(make_incident(), cfg)

        # No failed alerts file should be created
        assert not Path(failed_path).exists()


# ── robustness ────────────────────────────────────────────────────────────────

class TestRobustness:
    def test_dispatch_never_raises_on_network_error(self):
        """A broken webhook should never crash the engine."""
        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "webhook": {"enabled": True, "url": "http://127.0.0.1:1"},  # nothing listening
        })
        with patch("time.sleep"):  # skip retry delays in tests
            try:
                alerting.dispatch(make_incident(), cfg)
            except Exception as e:
                pytest.fail(f"dispatch raised unexpectedly: {e}")

    def test_dispatch_never_raises_on_missing_channel_keys(self):
        """Incomplete channel config should not crash dispatch."""
        cfg = make_cfg_with_alerts({
            "min_severity": "MEDIUM",
            "file": {"enabled": True},  # missing "path"
        })
        try:
            alerting.dispatch(make_incident(), cfg)
        except Exception as e:
            pytest.fail(f"dispatch raised with incomplete config: {e}")
