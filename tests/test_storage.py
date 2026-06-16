"""
test_storage.py — Incident persistence tests.

Covers:
  - Save and reload round-trips
  - Atomic write: temp file is removed after rename
  - Corruption recovery: loads backup when main file is corrupt
  - Empty file handling
  - Concurrent-safe append (load → merge → save)
"""

import json
import os
import pytest
import tempfile
from pathlib import Path

import storage


# ── helpers ───────────────────────────────────────────────────────────────────

def make_incident(ip="1.2.3.4", ts="2024-01-01 10:00:00",
                  sev="HIGH", reason="burst_detected", score=55.0):
    return {
        "ip": ip,
        "timestamp": ts,
        "severity": sev,
        "reason": reason,
        "score": score,
        "detail": "test incident",
    }


@pytest.fixture
def tmp_path_file(tmp_path):
    """Return a path string inside a fresh tmp directory."""
    return str(tmp_path / "incidents.json")


# ── round-trip ────────────────────────────────────────────────────────────────

class TestRoundTrip:
    def test_save_and_load(self, tmp_path_file):
        inc = make_incident()
        storage.save([inc], tmp_path_file)
        loaded = storage.load(tmp_path_file)
        assert len(loaded) == 1
        assert loaded[0]["ip"] == "1.2.3.4"

    def test_load_empty_when_file_absent(self, tmp_path):
        path = str(tmp_path / "nonexistent.json")
        result = storage.load(path)
        assert result == []

    def test_save_empty_list_is_noop(self, tmp_path_file):
        result = storage.save([], tmp_path_file)
        assert result is True
        assert not Path(tmp_path_file).exists()

    def test_multiple_saves_append(self, tmp_path_file):
        storage.save([make_incident(ip="1.1.1.1")], tmp_path_file)
        storage.save([make_incident(ip="2.2.2.2")], tmp_path_file)
        loaded = storage.load(tmp_path_file)
        assert len(loaded) == 2
        ips = {i["ip"] for i in loaded}
        assert "1.1.1.1" in ips
        assert "2.2.2.2" in ips

    def test_all_fields_preserved(self, tmp_path_file):
        inc = make_incident(ip="3.3.3.3", sev="MEDIUM", reason="medium_score", score=28.5)
        storage.save([inc], tmp_path_file)
        loaded = storage.load(tmp_path_file)
        assert loaded[0] == inc


# ── corruption recovery ───────────────────────────────────────────────────────

class TestCorruptionRecovery:
    def test_corrupt_main_falls_back_to_backup(self, tmp_path):
        main = str(tmp_path / "incidents.json")
        backup = str(tmp_path / "incidents.backup.json")

        # Write a valid backup
        inc = make_incident(ip="backup.ip")
        with open(backup, "w") as f:
            json.dump([inc], f)

        # Corrupt the main file
        with open(main, "w") as f:
            f.write("THIS IS NOT JSON {{{")

        loaded = storage.load(main)
        assert len(loaded) == 1
        assert loaded[0]["ip"] == "backup.ip"

    def test_both_corrupt_returns_empty(self, tmp_path):
        main = str(tmp_path / "incidents.json")
        backup = str(tmp_path / "incidents.backup.json")

        for path in (main, backup):
            with open(path, "w") as f:
                f.write("not json")

        loaded = storage.load(main)
        assert loaded == []

    def test_main_missing_uses_backup(self, tmp_path):
        main = str(tmp_path / "incidents.json")
        backup = str(tmp_path / "incidents.backup.json")

        inc = make_incident(ip="only.backup")
        with open(backup, "w") as f:
            json.dump([inc], f)

        # main does not exist
        loaded = storage.load(main)
        assert any(i["ip"] == "only.backup" for i in loaded)


# ── atomic write ─────────────────────────────────────────────────────────────

class TestAtomicWrite:
    def test_no_tmp_files_left_after_save(self, tmp_path):
        path = str(tmp_path / "incidents.json")
        storage.save([make_incident()], path)
        tmp_files = list(tmp_path.glob("*.tmp"))
        assert tmp_files == [], f"Stale tmp files found: {tmp_files}"

    def test_save_creates_parent_directories(self, tmp_path):
        nested = str(tmp_path / "a" / "b" / "c" / "incidents.json")
        storage.save([make_incident()], nested)
        assert Path(nested).exists()


# ── edge cases ────────────────────────────────────────────────────────────────

class TestEdgeCases:
    def test_load_non_list_json_returns_empty(self, tmp_path):
        path = tmp_path / "incidents.json"
        with open(path, "w") as f:
            json.dump({"not": "a list"}, f)
        result = storage.load(str(path))
        assert result == []

    def test_load_empty_json_array(self, tmp_path):
        path = tmp_path / "incidents.json"
        with open(path, "w") as f:
            json.dump([], f)
        result = storage.load(str(path))
        assert result == []

    def test_large_batch_save_and_load(self, tmp_path_file):
        incidents = [make_incident(ip=f"10.0.{i//256}.{i%256}") for i in range(1000)]
        storage.save(incidents, tmp_path_file)
        loaded = storage.load(tmp_path_file)
        assert len(loaded) == 1000


# ── retry / backup paths (Phase 8B gap coverage) ─────────────────────────────

class TestBackupFallback:
    def test_save_returns_false_on_write_failure(self, tmp_path, monkeypatch):
        """If all atomic writes fail, save() returns False."""
        import storage
        monkeypatch.setattr(storage, "_atomic_write", lambda *a, **k: False)
        path = str(tmp_path / "incidents.json")
        incidents = [{"ip": "1.2.3.4", "timestamp": "2024-01-01 00:00:00",
                      "severity": "HIGH", "reason": "burst_detected",
                      "score": 30.0, "detail": "test"}]
        result = storage.save(incidents, path)
        assert result is False

    def test_unexpected_data_type_in_file_returns_empty(self, tmp_path):
        """A JSON file containing a dict (not a list) is ignored gracefully."""
        import storage, json
        path = tmp_path / "bad.json"
        path.write_text(json.dumps({"not": "a list"}))
        result = storage.load(str(path))
        assert result == []
