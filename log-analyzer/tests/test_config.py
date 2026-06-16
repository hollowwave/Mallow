"""
tests/test_config.py — Coverage for config.py validation (Phase 8B gap fill)
"""

import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config


# ── helpers ──────────────────────────────────────────────────────────────────

def load_from_dict(overrides: dict):
    """Build a Config from DEFAULTS + overrides without touching disk."""
    data = dict(config.DEFAULTS)
    data.update(overrides)
    return config.Config(data)


# ── defaults ──────────────────────────────────────────────────────────────────

class TestDefaults:
    def test_burst_window_default(self):
        cfg = load_from_dict({})
        assert cfg.BURST_WINDOW == config.DEFAULTS["burst_window"]

    def test_max_ips_default(self):
        cfg = load_from_dict({})
        assert cfg.MAX_IPS == 100_000

    def test_audit_logging_default_false(self):
        cfg = load_from_dict({})
        assert cfg.AUDIT_LOGGING is False


# ── validation: type errors ───────────────────────────────────────────────────

class TestValidationTypeErrors:
    def test_string_for_burst_min_fail_falls_back_to_default(self, capsys):
        data = dict(config.DEFAULTS, burst_min_fail="bad")
        data = config._validate(data)
        assert data["burst_min_fail"] == config.DEFAULTS["burst_min_fail"]
        assert "burst_min_fail" in capsys.readouterr().out

    def test_float_for_int_field_falls_back_to_default(self, capsys):
        data = dict(config.DEFAULTS, burst_min_fail=3.5)
        data = config._validate(data)
        assert data["burst_min_fail"] == config.DEFAULTS["burst_min_fail"]

    def test_none_for_numeric_field_falls_back_to_default(self, capsys):
        data = dict(config.DEFAULTS, spray_min_users=None)
        data = config._validate(data)
        assert data["spray_min_users"] == config.DEFAULTS["spray_min_users"]


# ── validation: range errors ──────────────────────────────────────────────────

class TestValidationRangeErrors:
    def test_burst_window_below_minimum(self, capsys):
        data = dict(config.DEFAULTS, burst_window=0)
        data = config._validate(data)
        assert data["burst_window"] == config.DEFAULTS["burst_window"]
        assert "burst_window" in capsys.readouterr().out

    def test_max_ips_below_minimum(self, capsys):
        data = dict(config.DEFAULTS, max_ips=1)
        data = config._validate(data)
        assert data["max_ips"] == config.DEFAULTS["max_ips"]

    def test_max_events_above_maximum(self, capsys):
        data = dict(config.DEFAULTS, max_events_per_ip=99_999_999)
        data = config._validate(data)
        assert data["max_events_per_ip"] == config.DEFAULTS["max_events_per_ip"]


# ── validation: cross-key ─────────────────────────────────────────────────────

class TestValidationCrossKey:
    def test_high_threshold_must_exceed_medium(self, capsys):
        data = dict(config.DEFAULTS, threshold_medium=50, threshold_high=50)
        data = config._validate(data)
        assert data["threshold_high"] == config.DEFAULTS["threshold_high"]
        assert data["threshold_medium"] == config.DEFAULTS["threshold_medium"]
        assert "threshold" in capsys.readouterr().out

    def test_high_below_medium_also_corrected(self, capsys):
        data = dict(config.DEFAULTS, threshold_medium=100, threshold_high=10)
        data = config._validate(data)
        assert data["threshold_high"] > data["threshold_medium"]


# ── load from file ────────────────────────────────────────────────────────────

class TestLoadFromFile:
    def test_load_valid_json(self, tmp_path):
        f = tmp_path / "cfg.json"
        f.write_text(json.dumps({"burst_min_fail": 7}))
        cfg = config.load(str(f))
        assert cfg.BURST_MIN_FAIL == 7

    def test_missing_file_uses_defaults(self):
        cfg = config.load("/nonexistent/path/config.json")
        assert cfg.BURST_MIN_FAIL == config.DEFAULTS["burst_min_fail"]

    def test_invalid_json_uses_defaults(self, tmp_path, capsys):
        f = tmp_path / "bad.json"
        f.write_text("{ not valid json }")
        cfg = config.load(str(f))
        assert cfg.BURST_MIN_FAIL == config.DEFAULTS["burst_min_fail"]
