"""Fleet-mode MDM inventory imports, risk ranking, and differential monitoring."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Tuple

from .baseline import compare as baseline_compare
from .baseline import create as baseline_create
from .common import Findings, load_iocs
from .history_store import record_run
from .scoring import assessment_label, correlate


def _norm_header(h: str) -> str:
    return (h or "").strip().lower().replace(" ", "_")


def _row_norm(row: dict) -> Dict[str, str]:
    return {_norm_header(k): (v or "") for k, v in row.items()}


def _device_id(norm: Dict[str, str]) -> str:
    return norm.get("device_id") or norm.get("device") or norm.get("serial") or norm.get("imei") or "unknown"


def _score_row(norm: Dict[str, str], iocs: dict) -> Tuple[int, str, List[str], List[dict]]:
    host = iocs.get("host_clues", {})
    paired = host.get("paired_device_name", "tz-admin@android").lower()
    pkg_needle = host.get("package_needle", "tianzeadmin").lower()
    domains = [d.lower() for d in iocs.get("network", {}).get("domains", [])]

    device = _device_id(norm)
    blob = " ".join(norm.values()).lower()
    signals: List[str] = []
    findings_lite: List[dict] = []

    def hit(sid: str, title: str, detail: str, sev: str) -> None:
        signals.append(sid)
        findings_lite.append({"severity": sev, "title": title, "detail": detail, "signal_id": sid, "device_id": device})

    if paired in blob or paired in norm.get("paired_devices", "").lower():
        hit("paired_device", f"[{device}] tz-admin paired", norm.get("paired_devices", ""), "Critical")
    if pkg_needle in blob or pkg_needle in norm.get("packages", "").lower():
        hit("package", f"[{device}] tianzeadmin package", norm.get("packages", "")[:200], "Critical")
    adb_port = norm.get("adb_port") or norm.get("adb_tcp_port") or ""
    if adb_port.strip() == "5555":
        hit("adb_port", f"[{device}] ADB port 5555", adb_port, "High")
    a11y = norm.get("accessibility_services") or norm.get("accessibility") or ""
    if a11y and (pkg_needle in a11y.lower() or "tz" in a11y.lower()):
        hit("accessibility", f"[{device}] Suspicious accessibility", a11y[:300], "Critical")
    dns = norm.get("dns_cache") or norm.get("dns") or ""
    for domain in domains:
        if domain in blob or domain in dns.lower():
            hit("dns", f"[{device}] C2 domain {domain}", dns[:200], "High")
            break

    score, assessment, _ = correlate(signals)
    return score, assessment, signals, findings_lite


def read_csv_rows(path: Path) -> List[Dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return []
        return [_row_norm(row) for row in reader]


def inventory_snapshot(rows: List[Dict[str, str]]) -> dict:
    """Aggregate inventory fields for baseline/diff."""
    paired, a11y, packages, dns = set(), set(), set(), set()
    ports = set()
    for n in rows:
        if n.get("paired_devices"):
            paired.add(n["paired_devices"])
        if n.get("accessibility_services") or n.get("accessibility"):
            a11y.add(n.get("accessibility_services") or n.get("accessibility"))
        if n.get("packages"):
            for p in n["packages"].replace(";", ",").split(","):
                if p.strip():
                    packages.add(p.strip())
        if n.get("dns_cache") or n.get("dns"):
            dns.add(n.get("dns_cache") or n.get("dns"))
        if n.get("adb_port"):
            ports.add(n["adb_port"])
    return {
        "paired_devices": sorted(paired),
        "accessibility_services": sorted(a11y),
        "packages": sorted(packages),
        "dns_indicators": sorted(dns),
        "adb_port": sorted(ports),
        "device_count": len(rows),
        "signal_ids": [],
        "confidence_score": 0,
    }


def hunt_csv(path: Path, top: int = 10, record_history: bool = True) -> Findings:
    findings = Findings()
    iocs = load_iocs()
    path = Path(path)
    if not path.exists():
        findings.add("High", "mdm", "import", "MDM CSV missing", str(path), "")
        return findings

    rows = read_csv_rows(path)
    findings.add("Info", "mdm", "import", f"Loaded MDM rows: {len(rows)}", str(path), "")

    ranked: List[dict] = []
    for norm in rows:
        device = _device_id(norm)
        score, assessment, signals, lite = _score_row(norm, iocs)
        for item in lite:
            findings.add(
                item["severity"],
                "mdm",
                item["signal_id"],
                item["title"],
                item["detail"],
                device,
                signal_id=item["signal_id"],
            )
        ranked.append(
            {
                "device_id": device,
                "score": score,
                "assessment": assessment,
                "signal_ids": signals,
            }
        )
        if record_history and signals:
            record_run(device, score, assessment, signals, snapshot=norm, platform="mdm")

    ranked.sort(key=lambda r: r["score"], reverse=True)
    findings._fleet_ranking = ranked  # type: ignore[attr-defined]
    top_n = ranked[: max(1, top)]
    if any(r["score"] > 0 for r in ranked):
        lines = [f"{r['device_id']}  {r['score']}" for r in top_n if r["score"] > 0]
        findings.add(
            "Info",
            "mdm",
            "fleet_rank",
            f"Top {len(lines)} riskiest devices",
            "\n".join(lines) if lines else "(none)",
            signal_id="",
        )
    else:
        findings.add("Info", "mdm", "summary", "No high-confidence TZRat rows in MDM export", str(path), "")

    return findings


def attach_fleet_to_report(report: dict, findings: Findings) -> dict:
    ranked = getattr(findings, "_fleet_ranking", None)
    if ranked is not None:
        report["fleet_ranking"] = ranked
        report["fleet_top"] = [r for r in ranked if r["score"] > 0][:10]
    return report


def diff_inventories(old_csv: Path, new_csv: Path, baseline_name: str = "") -> dict:
    old_rows = read_csv_rows(Path(old_csv))
    new_rows = read_csv_rows(Path(new_csv))
    old_snap = inventory_snapshot(old_rows)
    new_snap = inventory_snapshot(new_rows)

    # Per-device diffs
    old_map = {_device_id(r): r for r in old_rows}
    new_map = {_device_id(r): r for r in new_rows}
    device_changes: List[dict] = []
    for did, nrow in new_map.items():
        orow = old_map.get(did)
        if not orow:
            device_changes.append({"device_id": did, "kind": "new_device", "detail": "Device appeared in inventory"})
            continue
        for field in ("paired_devices", "accessibility_services", "accessibility", "packages", "dns_cache", "dns", "adb_port"):
            ov = (orow.get(field) or "").strip()
            nv = (nrow.get(field) or "").strip()
            if field == "accessibility" and not ov and not nv:
                continue
            if ov != nv and (nv or ov):
                device_changes.append(
                    {
                        "device_id": did,
                        "kind": "field_changed",
                        "field": field,
                        "detail": f"{field}: '{ov}' → '{nv}'",
                    }
                )
    for did in old_map:
        if did not in new_map:
            device_changes.append({"device_id": did, "kind": "removed_device", "detail": "Device left inventory"})

    fleet_cmp = None
    if baseline_name:
        baseline_create(baseline_name, {"confidence_score": 0, "findings": []}, extra=old_snap)
        # overwrite with explicit old snap
        from .history_store import save_baseline

        save_baseline(baseline_name, old_snap)
        fleet_cmp = baseline_compare(baseline_name, new_snap)

    return {
        "old_csv": str(old_csv),
        "new_csv": str(new_csv),
        "old_device_count": len(old_rows),
        "new_device_count": len(new_rows),
        "device_changes": device_changes,
        "change_count": len(device_changes),
        "fleet_baseline_compare": fleet_cmp,
        "summary": f"{len(device_changes)} inventory change(s) across fleet",
    }


def write_diff_json(path: Path, payload: dict) -> None:
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
