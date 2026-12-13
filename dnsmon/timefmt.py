"""Display formatting for timestamps. Stored data stays ISO 8601 / UTC."""
from __future__ import annotations

from datetime import datetime, timezone

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo("Europe/Zurich")
except Exception:  # noqa: BLE001  (no tz database: fall back to UTC)
    TZ = timezone.utc

FMT = "%d.%m.%Y %H:%M:%S %Z"  # 11.12.2026 01:12:08 CET


def local(ts: str | datetime | None = None) -> str:
    """ISO string or datetime (naive = UTC) -> '11.12.2026 01:12:08 CET' in Europe/Zurich.
    None -> current time. Unparseable strings are returned unchanged."""
    if ts is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(ts, datetime):
        dt = ts
    else:
        if not ts:
            return ""
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return ts
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(TZ).strftime(FMT)
