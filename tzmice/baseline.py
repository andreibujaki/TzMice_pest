"""Baseline create/compare — time-awareness for devices and MDM inventories."""

from __future__ import annotations

from typing import Any, Dict, List, Set

from .history_store import load_baseline, save_baseline


def snapshot_from_report(report: dict, extra: Dict[str, Any] | None = None) -> dict:
    findings = report.get("findings", [])
    signals = sorted({f.get("signal_id") for f in findings if f.get("signal_id")})
    snap = {
        "confidence_score": report.get("confidence_score", 0),
        "assessment": report.get("assessment", ""),
        "overall_severity": report.get("overall_severity", ""),
        "signal_ids": signals,
        "titles": [f.get("title") for f in findings if f.get("severity") in ("Critical", "High", "Medium")],
        "evidence": [f.get("evidence") for f in findings if f.get("evidence")],
    }
    if extra:
        snap.update(extra)
    return snap


def create(name: str, report: dict, extra: Dict[str, Any] | None = None) -> dict:
    snap = snapshot_from_report(report, extra)
    path = save_baseline(name, snap)
    return {"name": name, "path": str(path), "snapshot": snap}


def _set(val) -> Set[str]:
    if val is None:
        return set()
    if isinstance(val, (list, tuple, set)):
        return {str(x).strip() for x in val if str(x).strip()}
    return {str(val).strip()} if str(val).strip() else set()


def compare(baseline_name: str, current: dict) -> dict:
    """Compare baseline snapshot to current snapshot/report."""
    base = load_baseline(baseline_name)
    old = base.get("snapshot", {})
    new = current if "signal_ids" in current else snapshot_from_report(current)

    changes: List[dict] = []

    def add(kind: str, field: str, detail: str, severity: str = "High") -> None:
        changes.append({"kind": kind, "field": field, "detail": detail, "severity": severity})

    old_signals = _set(old.get("signal_ids"))
    new_signals = _set(new.get("signal_ids"))
    for s in sorted(new_signals - old_signals):
        add("added", "signal_id", f"New evidence signal: {s}", "Critical" if s in ("paired_device", "ioc_hash", "package") else "High")
    for s in sorted(old_signals - new_signals):
        add("removed", "signal_id", f"Evidence signal gone: {s}", "Medium")

    # Inventory-style fields (MDM / device state snapshots)
    for field in (
        "paired_devices",
        "accessibility_services",
        "packages",
        "dns_indicators",
        "adb_port",
        "wireless_debugging",
    ):
        o = _set(old.get(field)) if not isinstance(old.get(field), str) else _set([old.get(field)])
        n = _set(new.get(field)) if not isinstance(new.get(field), str) else _set([new.get(field)])
        # strings that are single values
        if isinstance(old.get(field), str) and isinstance(new.get(field), str):
            if (old.get(field) or "") != (new.get(field) or ""):
                add(
                    "changed",
                    field,
                    f"{field}: '{old.get(field)}' → '{new.get(field)}'",
                    "Critical" if field in ("paired_devices", "adb_port", "wireless_debugging") else "High",
                )
            continue
        for item in sorted(n - o):
            add("added", field, f"New {field}: {item}", "Critical" if "tz-admin" in item.lower() or field == "paired_devices" else "High")
        for item in sorted(o - n):
            add("removed", field, f"Removed {field}: {item}", "Low")

    old_score = int(old.get("confidence_score") or 0)
    new_score = int(new.get("confidence_score") or 0)
    if new_score != old_score:
        add("changed", "confidence_score", f"Score {old_score} → {new_score}", "High" if new_score > old_score else "Medium")

    return {
        "baseline": baseline_name,
        "baseline_created_utc": base.get("created_utc"),
        "old_score": old_score,
        "new_score": new_score,
        "change_count": len(changes),
        "changes": changes,
        "summary": (
            f"{len(changes)} change(s); score {old_score}→{new_score}"
            if changes
            else "No material differences from baseline"
        ),
    }
