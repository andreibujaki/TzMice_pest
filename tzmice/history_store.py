"""Local device scan history (JSONL) for trends and baselines."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .common import KIT_ROOT

HISTORY_DIR = KIT_ROOT / "state" / "history"
BASELINE_DIR = KIT_ROOT / "state" / "baselines"


def _ensure() -> None:
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)


def record_run(
    device_id: str,
    score: int,
    assessment: str,
    signal_ids: List[str],
    snapshot: Optional[dict] = None,
    platform: str = "android",
) -> Path:
    _ensure()
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in device_id)[:80] or "unknown"
    path = HISTORY_DIR / f"{safe}.jsonl"
    row = {
        "device_id": device_id,
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "score": score,
        "assessment": assessment,
        "signal_ids": signal_ids,
        "platform": platform,
        "snapshot": snapshot or {},
    }
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")
    return path


def load_history(device_id: str) -> List[dict]:
    _ensure()
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in device_id)[:80] or "unknown"
    path = HISTORY_DIR / f"{safe}.jsonl"
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def trend_label(device_id: str) -> str:
    rows = load_history(device_id)
    if len(rows) < 2:
        return "insufficient history"
    a, b = rows[-2]["score"], rows[-1]["score"]
    if b > a + 5:
        return "Risk trend increasing"
    if b < a - 5:
        return "Risk trend decreasing"
    return "Risk trend stable"


def save_baseline(name: str, snapshot: dict) -> Path:
    _ensure()
    path = BASELINE_DIR / f"{name}.json"
    payload = {
        "name": name,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "snapshot": snapshot,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_baseline(name: str) -> dict:
    path = BASELINE_DIR / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(f"baseline not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def list_baselines() -> List[str]:
    _ensure()
    return sorted(p.stem for p in BASELINE_DIR.glob("*.json"))
