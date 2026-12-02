"""IOC pack freshness helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

DEFAULT_STALE_DAYS = 90


def ioc_age_info(iocs: dict, stale_after: int = DEFAULT_STALE_DAYS) -> Dict[str, Any]:
    raw = str(iocs.get("updated") or "")
    # accept YYYY-MM-DD or YYYY.MM.DD
    normalized = raw.replace(".", "-")[:10]
    age_days = None
    try:
        dt = datetime.strptime(normalized, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - dt).days
    except ValueError:
        age_days = None
    stale = bool(age_days is not None and age_days > stale_after)
    return {
        "ioc_pack_updated": raw,
        "ioc_pack_age_days": age_days,
        "ioc_pack_stale": stale,
        "ioc_pack_stale_after_days": stale_after,
    }


def format_ioc_age(info: Dict[str, Any]) -> str:
    days = info.get("ioc_pack_age_days")
    if days is None:
        return "IOC pack age: unknown"
    msg = f"IOC pack age: {days} days"
    if info.get("ioc_pack_stale"):
        msg += f" (exceeds {info.get('ioc_pack_stale_after_days')} days)"
    return msg
