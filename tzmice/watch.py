"""Lab-only read-only watch loop for Android ADB state changes."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .android import _adb_bin, _devices, _shell
from .common import load_iocs


def _snapshot(serial: str) -> dict:
    iocs = load_iocs()
    paired_needle = iocs.get("host_clues", {}).get("paired_device_name", "tz-admin@android")
    a11y = _shell(serial, "settings get secure enabled_accessibility_services").strip()
    adb_port = _shell(serial, "getprop service.adb.tcp.port").strip()
    dumps = _shell(serial, "dumpsys adb")
    paired = paired_needle if paired_needle.lower() in dumps.lower() else ""
    return {
        "time": datetime.now(timezone.utc).isoformat(),
        "serial": serial,
        "accessibility_services": a11y,
        "adb_port": adb_port,
        "paired_devices": paired,
        "wireless_debugging": "on" if "wireless" in dumps.lower() else "unknown",
    }


def watch_android(
    serial: Optional[str] = None,
    interval: int = 60,
    iterations: int = 10,
    out_jsonl: Optional[str] = None,
) -> list:
    """Periodically sample ADB settings. Read-only. Lab use."""
    if not _adb_bin():
        raise RuntimeError("adb not found on PATH")
    serials = [serial] if serial else _devices()
    if not serials:
        raise RuntimeError("No authorized Android device")
    ser = serials[0]
    out_path = Path(out_jsonl) if out_jsonl else None
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)

    prev = None
    events = []
    print(f"[watch] lab mode serial={ser} interval={interval}s iterations={iterations} (read-only)")
    for i in range(iterations):
        snap = _snapshot(ser)
        changes = []
        if prev:
            for k in ("accessibility_services", "adb_port", "paired_devices", "wireless_debugging"):
                if (prev.get(k) or "") != (snap.get(k) or ""):
                    changes.append({"field": k, "from": prev.get(k), "to": snap.get(k)})
                    print(f"[watch] CHANGE {k}: {prev.get(k)!r} → {snap.get(k)!r}")
        row = {"iteration": i + 1, "snapshot": snap, "changes": changes}
        events.append(row)
        if out_path:
            with out_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
        prev = snap
        if i + 1 < iterations:
            time.sleep(max(5, interval))
    return events
