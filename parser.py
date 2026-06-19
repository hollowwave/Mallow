import re
from datetime import datetime

# BUG FIX (Phase 8A): Require an explicit event type token.
# Previously a line with no LOGIN_FAIL/LOGIN_SUCCESS was silently treated
# as SUCCESS because the else-branch defaulted to "SUCCESS".
_VALID_EVENTS = {"LOGIN_FAIL", "LOGIN_SUCCESS"}

# ── sshd format patterns ──────────────────────────────────────────────────────
# Matches standard OpenSSH auth log lines, e.g.:
#   Jun 17 10:00:00 hostname sshd[1234]: Failed password for admin from 1.2.3.4 port 22 ssh2
#   Jun 17 10:00:00 hostname sshd[1234]: Failed password for invalid user nobody from 1.2.3.4 port 22 ssh2
#   Jun 17 10:00:00 hostname sshd[1234]: Accepted password for alice from 10.0.0.5 port 54321 ssh2
#   Jun 17 10:00:00 hostname sshd[1234]: Disconnecting invalid user root 1.2.3.4 port 22: Too many authentication failures
_SSHD_FAIL = re.compile(
    r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?:Failed \w+ for (?:invalid user )?(\S+) from ([\d.a-fA-F:]+)|"
    r"Disconnecting invalid user (\S+) ([\d.a-fA-F:]+))"
)
_SSHD_SUCCESS = re.compile(
    r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted \w+ for (\S+) from ([\d.a-fA-F:]+)"
)
_SSHD_TS_FMT = "%b %d %H:%M:%S"


def _parse_sshd(line: str):
    """
    Try to parse an OpenSSH auth log line.
    Returns (datetime, ip, user, event_type) or None.
    """
    year = datetime.now().year

    m = _SSHD_FAIL.search(line)
    if m:
        ts_str = m.group(1)
        user   = m.group(2) or m.group(4)
        ip     = m.group(3) or m.group(5)
        try:
            ts = datetime.strptime(f"{ts_str} {year}", f"{_SSHD_TS_FMT} %Y")
            return ts, ip, user or None, "FAIL"
        except ValueError:
            return None

    m = _SSHD_SUCCESS.search(line)
    if m:
        ts_str, user, ip = m.group(1), m.group(2), m.group(3)
        try:
            ts = datetime.strptime(f"{ts_str} {year}", f"{_SSHD_TS_FMT} %Y")
            return ts, ip, user, "SUCCESS"
        except ValueError:
            return None

    return None


def parse_line(line: str):
    """
    Parse a single log line. Supports two formats:

    Native format:
      2024-01-01 10:00:00 LOGIN_FAIL user=admin ip=1.2.3.4

    OpenSSH / sshd format:
      Jun 17 10:00:00 hostname sshd[1234]: Failed password for admin from 1.2.3.4 port 22 ssh2
      Jun 17 10:00:00 hostname sshd[1234]: Accepted password for alice from 10.0.0.5 port 22 ssh2

    Returns (datetime, ip, user, event_type) or None if the line is malformed.

    user       is the value of the user= field, or None if missing.
    event_type is either "FAIL" or "SUCCESS".

    Rejects:
      - Lines with fewer than 3 whitespace-separated tokens
      - Lines whose timestamp does not match either expected format
      - Lines that contain null bytes (\\x00) — indicative of binary/corrupted input
      - Lines with an empty ip= value
      - Lines with no LOGIN_FAIL or LOGIN_SUCCESS token (native format)
    """
    try:
        # Normalise Unicode: encode to UTF-8 and back, replacing anything
        # that cannot round-trip (surrogates, overlong sequences, etc.).
        # This prevents codec errors deeper in the stack and ensures all
        # comparisons operate on clean text.
        line = line.encode("utf-8", errors="replace").decode("utf-8", errors="replace")

        # BUG FIX: null bytes indicate corrupted or binary input — reject immediately.
        if "\x00" in line:
            return None

        # Try sshd format first (contains "sshd[" as a reliable marker)
        if "sshd[" in line:
            return _parse_sshd(line)

        parts = line.split()
        if len(parts) < 3:
            return None

        ts = datetime.strptime(f"{parts[0]} {parts[1]}", "%Y-%m-%d %H:%M:%S")

        ip = next((p.split("=", 1)[1] for p in parts if p.startswith("ip=")), None)
        if not ip:
            return None

        _user_raw = next((p.split("=", 1)[1] for p in parts if p.startswith("user=")), None)
        user = _user_raw if _user_raw else None

        # BUG FIX: require an explicit event type — never default to SUCCESS.
        event_token = next((p for p in parts if p in _VALID_EVENTS), None)
        if event_token is None:
            return None

        event_type = "FAIL" if event_token == "LOGIN_FAIL" else "SUCCESS"
        return ts, ip, user, event_type

    except (ValueError, IndexError):
        return None
