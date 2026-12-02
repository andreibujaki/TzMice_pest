"""Evidence correlation scoring for TzMice_pest v2."""

from __future__ import annotations

from typing import Dict, Iterable, List, Set, Tuple

# Additive weights for distinct evidence classes (capped later).
EVIDENCE_WEIGHTS: Dict[str, int] = {
    "ioc_hash": 80,
    "paired_device": 60,
    "package": 40,
    "adb_port": 30,
    "network_c2": 20,
    "dns": 20,
    "hosts": 20,
    "process_scrcpy": 15,
    "filesystem_scrcpy": 15,
    "filesystem_spake": 15,
    "filesystem_keylog": 25,
    "filesystem_silence": 15,
    "accessibility": 25,
    "device_admin": 20,
    "apk_string": 10,
    "file_string": 10,
    "profile_string": 10,
    "yara": 25,
    "lure_url": 15,
    "process_adb": 8,
    "vpn_profile": 10,
    "dns_override": 10,
    "related_hunt": 5,
}

# Categories that map into evidence classes when signal_id absent
CATEGORY_ALIASES = {
    "ioc_hash": "ioc_hash",
    "paired_device": "paired_device",
    "package": "package",
    "adb_port": "adb_port",
    "network": "network_c2",
    "dns": "dns",
    "dns_cache": "dns",
    "hosts": "hosts",
    "process": "process_scrcpy",  # refined by evidence text in callers
    "filesystem": "filesystem_scrcpy",
    "accessibility": "accessibility",
    "device_admin": "device_admin",
    "apk_string": "apk_string",
    "file_string": "file_string",
    "profile_string": "profile_string",
    "yara": "yara",
    "export": "profile_string",
    "related_hunt": "related_hunt",
}


def assessment_label(score: int) -> str:
    if score >= 85:
        return "Likely TZRat"
    if score >= 60:
        return "Suspicious — investigate TZRat"
    if score >= 35:
        return "Weak TZRat indicators"
    if score > 0:
        return "Contextual noise / weak signals"
    return "No TZRat indicators"


def correlate(signal_ids: Iterable[str]) -> Tuple[int, str, List[dict]]:
    """Return (score 0-100, assessment, breakdown)."""
    seen: Set[str] = set()
    breakdown: List[dict] = []
    total = 0
    for sid in signal_ids:
        if not sid or sid in seen:
            continue
        weight = EVIDENCE_WEIGHTS.get(sid)
        if weight is None:
            continue
        seen.add(sid)
        total += weight
        breakdown.append({"signal": sid, "weight": weight})
    score = min(100, total)
    return score, assessment_label(score), breakdown


def revise_severity(signal_ids: Set[str], base_severity: str) -> str:
    """
    Revised severity model:
      Critical — known hash, tz-admin, or multiple strong TZRat artifacts together
      High — tianzeadmin, Accessibility+5555, published C2
      Medium — scrcpy/adb/standalone 5555
      Low/Info — context
    """
    strong = {"ioc_hash", "paired_device"}
    combo_parts = {"package", "accessibility", "adb_port", "network_c2", "dns", "filesystem_keylog", "yara"}
    medium_only = {"process_scrcpy", "process_adb", "adb_port"}

    if signal_ids & strong:
        return "Critical"
    if len(signal_ids & combo_parts) >= 2:
        return "Critical"
    if "package" in signal_ids or "accessibility" in signal_ids and "adb_port" in signal_ids:
        return "High"
    if signal_ids & {"network_c2", "dns", "hosts", "filesystem_keylog", "yara", "filesystem_spake"}:
        return "High"
    if signal_ids & medium_only or "process_scrcpy" in signal_ids:
        if base_severity in ("Critical", "High"):
            # demote lone medium signals unless combined
            if signal_ids <= medium_only or signal_ids <= {"process_scrcpy", "process_adb"}:
                return "Medium"
        return "Medium" if base_severity != "Info" else "Medium"
    return base_severity
