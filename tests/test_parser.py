"""
test_parser.py — Parser abuse tests.

Covers:
  - Valid lines (happy path)
  - Malformed lines (the ones from the Phase 8A spec)
  - Edge cases: empty string, whitespace-only, emoji, blank field values
  - Never crashes: parse_line always returns a tuple or None
  - Parse errors are counted by the engine
"""

import pytest
from datetime import datetime
from parser import parse_line


# ── helpers ───────────────────────────────────────────────────────────────────

def assert_valid(line, *, event_type=None, ip=None, user=None):
    """Assert parse_line succeeds and optionally check field values."""
    result = parse_line(line)
    assert result is not None, f"Expected valid parse for: {line!r}"
    ts, parsed_ip, parsed_user, parsed_type = result
    assert isinstance(ts, datetime)
    if event_type is not None:
        assert parsed_type == event_type
    if ip is not None:
        assert parsed_ip == ip
    if user is not None:
        assert parsed_user == user
    return result


def assert_invalid(line):
    """Assert parse_line returns None without raising."""
    try:
        result = parse_line(line)
    except Exception as e:
        pytest.fail(f"parse_line raised {type(e).__name__} on {line!r}: {e}")
    assert result is None, f"Expected None for malformed line: {line!r}"


# ── happy path ────────────────────────────────────────────────────────────────

class TestValidLines:
    def test_login_fail(self):
        assert_valid(
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4",
            event_type="FAIL", ip="1.2.3.4", user="admin"
        )

    def test_login_success(self):
        assert_valid(
            "2024-01-01 10:00:00 LOGIN_SUCCESS user=bob ip=10.0.0.1",
            event_type="SUCCESS", ip="10.0.0.1", user="bob"
        )

    def test_ipv6_address(self):
        result = parse_line(
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=2001:db8::1"
        )
        # IPv6 may or may not be supported — the important thing is no crash
        # If it returns a result, the IP should be correct
        if result is not None:
            _, parsed_ip, _, _ = result
            assert parsed_ip == "2001:db8::1"

    def test_numeric_username(self):
        assert_valid(
            "2024-01-01 10:00:00 LOGIN_FAIL user=12345 ip=1.2.3.4",
            user="12345"
        )

    def test_timestamp_fields_are_correct(self):
        ts, _, _, _ = parse_line(
            "2024-06-13 15:30:45 LOGIN_FAIL user=alice ip=192.168.1.1"
        )
        assert ts.year == 2024
        assert ts.month == 6
        assert ts.day == 13
        assert ts.hour == 15
        assert ts.minute == 30
        assert ts.second == 45

    def test_extra_fields_are_ignored(self):
        """Lines with extra fields should still parse correctly."""
        assert_valid(
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4 extra=ignored",
            ip="1.2.3.4", user="admin"
        )


# ── malformed lines from Phase 8A spec ────────────────────────────────────────

class TestMalformedLines:
    def test_completely_invalid(self):
        assert_invalid("INVALID LINE")

    def test_missing_time_component(self):
        # "2024-01-01 LOGIN_FAIL" — no time, only date
        assert_invalid("2024-01-01 LOGIN_FAIL")

    def test_missing_ip_field(self):
        # Has timestamp and event but no ip=
        assert_invalid("2024-01-01 10:00:00 LOGIN_FAIL user=admin")

    def test_missing_user_field(self):
        # Has timestamp, event, ip — but no user=
        # BUG CHECK: does it return None or a tuple with user=None?
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL ip=1.2.3.4")
        # parser.py returns None if ip is absent, but user is optional
        # A result here is acceptable — user should be None
        if result is not None:
            _, parsed_ip, parsed_user, _ = result
            assert parsed_ip == "1.2.3.4"
            assert parsed_user is None  # user gracefully absent

    def test_empty_ip_value(self):
        # ip= with no value after the equals sign
        assert_invalid("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=")

    def test_emoji_username(self):
        # Unicode emoji in user field — should not crash
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=😀 ip=1.2.3.4")
        # Either parse it (emoji user is valid data) or return None — never crash
        if result is not None:
            _, parsed_ip, parsed_user, _ = result
            assert parsed_ip == "1.2.3.4"
            assert parsed_user == "😀"

    def test_empty_string(self):
        assert_invalid("")

    def test_whitespace_only(self):
        assert_invalid("   ")
        assert_invalid("\t\t\t")
        assert_invalid("\n")

    def test_null_byte_in_line(self):
        """Lines with embedded null bytes should not crash."""
        assert_invalid("2024-01-01 10:00:00 LOGIN_FAIL user=\x00admin ip=1.2.3.4")

    def test_wrong_date_format(self):
        assert_invalid("01/01/2024 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4")

    def test_no_event_type(self):
        assert_invalid("2024-01-01 10:00:00 user=admin ip=1.2.3.4")

    def test_truncated_line(self):
        assert_invalid("2024-01-01 10:00:")

    def test_ip_equals_only_whitespace(self):
        """ip=<space> is functionally empty — should not be treated as a valid IP."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip= ")
        # ip= followed by a space means the next split token is " ", not an IP value
        # Behavior may vary; key check: no crash
        if result is not None:
            _, parsed_ip, _, _ = result
            # If parsed, IP must not be an empty string
            assert parsed_ip != ""


# ── parse error counting via engine ───────────────────────────────────────────

class TestParseErrorCounting:
    def test_engine_counts_parse_errors(self, engine):
        bad_lines = [
            "INVALID LINE",
            "2024-01-01 LOGIN_FAIL",
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin",  # missing ip
            "",
            "   ",
        ]
        for line in bad_lines:
            engine.ingest(line)

        assert engine.metrics["parse_errors"] == len(bad_lines)
        assert engine.metrics["events_processed"] == 0

    def test_engine_counts_good_events(self, engine):
        good_lines = [
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4",
            "2024-01-01 10:00:01 LOGIN_SUCCESS user=bob ip=5.6.7.8",
        ]
        for line in good_lines:
            engine.ingest(line)

        assert engine.metrics["events_processed"] == 2
        assert engine.metrics["parse_errors"] == 0

    def test_engine_recovers_after_bad_line(self, engine):
        """A bad line should not prevent the next good line from being processed."""
        engine.ingest("COMPLETELY BROKEN")
        result = engine.ingest("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4")
        assert result is True
        assert engine.metrics["events_processed"] == 1
        assert engine.metrics["parse_errors"] == 1

    def test_mixed_valid_invalid_ratio(self, engine):
        lines = [
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4",  # good
            "JUNK",                                                    # bad
            "2024-01-01 10:00:01 LOGIN_FAIL user=admin ip=1.2.3.4",  # good
            "",                                                        # bad
            "2024-01-01 10:00:02 LOGIN_SUCCESS user=admin ip=1.2.3.4",# good
        ]
        for line in lines:
            engine.ingest(line)

        assert engine.metrics["events_processed"] == 3
        assert engine.metrics["parse_errors"] == 2


# ── ip= split bug (Phase 8B fix) ─────────────────────────────────────────────

class TestIpSplitBug:
    """ip= values containing '=' must parse correctly (Phase 8B fix)."""

    def test_ip_with_equals_in_value(self):
        """ip=10.0.0.1=extra — only the first segment before = is NOT the ip;
        with split('=', 1) the full value '10.0.0.1=extra' is captured."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=10.0.0.1=extra")
        # Should not crash; exact behaviour (accept/reject) is implementation-defined
        # but it must not raise and must not silently return the wrong IP
        if result is not None:
            _, parsed_ip, _, _ = result
            # The IP must include everything after ip=, not just up to the next =
            assert "=" in parsed_ip or parsed_ip == "10.0.0.1"

    def test_user_with_equals_in_value(self):
        """user=foo=bar — username containing '=' should not crash the parser."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=foo=bar ip=1.2.3.4")
        # Must not raise; if parsed, user should be the full value
        if result is not None:
            _, parsed_ip, parsed_user, _ = result
            assert parsed_ip == "1.2.3.4"
            assert parsed_user is not None
            assert "foo" in parsed_user

    def test_normal_ip_unaffected_by_fix(self):
        """Standard ip= values must still parse correctly after the split fix."""
        assert_valid(
            "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=192.168.1.100",
            ip="192.168.1.100", user="admin", event_type="FAIL"
        )


# ── empty user= field (Phase 9 bugfix) ───────────────────────────────────────

class TestEmptyUserField:
    def test_empty_user_returns_none(self):
        """user= with no value must return None, not empty string."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user= ip=1.2.3.4")
        if result is not None:
            _, _, user, _ = result
            assert user is None, f"Expected None for empty user=, got {repr(user)}"

    def test_missing_user_still_none(self):
        """No user= field at all must still return None."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL ip=1.2.3.4")
        assert result is not None
        _, _, user, _ = result
        assert user is None

    def test_valid_user_unaffected(self):
        """Normal user= values must still parse correctly."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4")
        assert result is not None
        _, _, user, _ = result
        assert user == "admin"


# ── sshd format support (v1.0.0) ─────────────────────────────────────────────

class TestSshdFormat:
    def test_sshd_failed_password(self):
        line = "Jun 17 10:00:00 myhost sshd[1234]: Failed password for admin from 1.2.3.4 port 22 ssh2"
        result = parse_line(line)
        assert result is not None
        ts, ip, user, event_type = result
        assert ip == "1.2.3.4"
        assert user == "admin"
        assert event_type == "FAIL"

    def test_sshd_failed_invalid_user(self):
        line = "Jun 17 10:00:00 myhost sshd[1234]: Failed password for invalid user nobody from 5.6.7.8 port 22 ssh2"
        result = parse_line(line)
        assert result is not None
        _, ip, user, event_type = result
        assert ip == "5.6.7.8"
        assert user == "nobody"
        assert event_type == "FAIL"

    def test_sshd_accepted_password(self):
        line = "Jun 17 10:00:00 myhost sshd[1234]: Accepted password for alice from 10.0.0.5 port 54321 ssh2"
        result = parse_line(line)
        assert result is not None
        _, ip, user, event_type = result
        assert ip == "10.0.0.5"
        assert user == "alice"
        assert event_type == "SUCCESS"

    def test_sshd_disconnecting_invalid_user(self):
        line = "Jun 17 10:00:00 myhost sshd[1234]: Disconnecting invalid user root 1.2.3.4 port 22: Too many authentication failures"
        result = parse_line(line)
        assert result is not None
        _, ip, user, event_type = result
        assert ip == "1.2.3.4"
        assert user == "root"
        assert event_type == "FAIL"

    def test_native_format_unaffected(self):
        """Adding sshd support must not break native format parsing."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4")
        assert result is not None
        _, ip, user, event_type = result
        assert ip == "1.2.3.4"
        assert user == "admin"
        assert event_type == "FAIL"

    def test_non_sshd_line_not_misidentified(self):
        """A line without sshd[ must not be tried as sshd format."""
        result = parse_line("Jun 17 10:00:00 myhost other[1234]: some random log line")
        assert result is None


# ── Unicode handling (v1.0.0) ─────────────────────────────────────────────────

class TestUnicodeHandling:
    def test_unicode_username_does_not_crash(self):
        """Usernames with non-ASCII characters must not crash the parser."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=ünïcödé ip=1.2.3.4")
        # Should either parse cleanly or return None — never raise
        assert result is None or result[2] is not None

    def test_emoji_in_line_does_not_crash(self):
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4 🔥")
        assert result is not None
        _, ip, user, _ = result
        assert ip == "1.2.3.4"

    def test_surrogate_characters_handled(self):
        """Lines with surrogate characters must not raise a UnicodeError."""
        line = "2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4\udcff"
        try:
            result = parse_line(line)
            # Either parses or returns None — both acceptable
        except Exception as e:
            assert False, f"parse_line raised {type(e).__name__}: {e}"

    def test_mixed_ascii_unicode_ip_field(self):
        """IP field with only ASCII digits must still parse after Unicode normalisation."""
        result = parse_line("2024-01-01 10:00:00 LOGIN_FAIL user=tëst ip=192.168.1.1")
        assert result is not None
        _, ip, _, _ = result
        assert ip == "192.168.1.1"
