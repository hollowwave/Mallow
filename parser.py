from datetime import datetime

# BUG FIX (Phase 8A): Require an explicit event type token.
# Previously a line with no LOGIN_FAIL/LOGIN_SUCCESS was silently treated
# as SUCCESS because the else-branch defaulted to "SUCCESS".
_VALID_EVENTS = {"LOGIN_FAIL", "LOGIN_SUCCESS"}


def parse_line(line: str):
    """
    Parse a single log line.
    Returns (datetime, ip, user, event_type) or None if the line is malformed.

    user       is the value of the user= field, or None if missing.
    event_type is either "FAIL" or "SUCCESS".

    Rejects:
      - Lines with fewer than 3 whitespace-separated tokens
      - Lines whose timestamp does not match %Y-%m-%d %H:%M:%S exactly
      - Lines that contain null bytes (\\x00) — indicative of binary/corrupted input
      - Lines with an empty ip= value
      - Lines with no LOGIN_FAIL or LOGIN_SUCCESS token (previously defaulted to SUCCESS)
    """
    try:
        # BUG FIX: null bytes indicate corrupted or binary input — reject immediately.
        if "\x00" in line:
            return None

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
