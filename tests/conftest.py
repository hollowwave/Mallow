"""
conftest.py — Shared fixtures for all test modules.

Adds the log-analyzer directory to sys.path so every test can import
parser, engine, storage, alerting, etc. directly without install.
"""

import sys
import os
import pytest

# Make the log-analyzer package importable from anywhere pytest is run
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod
from engine import SecurityEngine


# ── shared helpers ────────────────────────────────────────────────────────────

def make_cfg(**overrides):
    """Return a Config built from defaults, optionally overriding specific keys."""
    from config import DEFAULTS, Config
    data = dict(DEFAULTS)
    data.update(overrides)
    return Config(data)


def make_engine(**cfg_overrides):
    """Return a SecurityEngine with a test-friendly config."""
    cfg = make_cfg(**cfg_overrides)
    return SecurityEngine(cfg)


# ── fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def cfg():
    return make_cfg()


@pytest.fixture
def engine():
    return make_engine()


@pytest.fixture
def fast_engine():
    """Engine with low thresholds so tests don't need mountains of events."""
    return make_engine(
        burst_window=30,
        burst_min_fail=3,
        threshold_medium=15.0,
        threshold_high=30.0,
        spray_window=60,
        spray_min_users=3,
        distributed_window=60,
        distributed_min_ips=3,
        alert_cooldown=0,          # no dedup delay in unit tests
    )
