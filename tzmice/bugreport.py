"""Offline Android bugreport / backup / export parsers (read-only)."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .common import Findings, load_iocs, text_ioc_needles

# Common paths inside `adb bugreport` zip layouts (vary by OEM/Android version)
INTERESTING_NAME_HINTS = (
    "dumpstate",
    "dumpsys",
    "packages",
    "package",
    "accessibility",
    "device_policy",
    "adb",
    "wifi",
    "netstats",
    "connectivity",
    "settings_",
    "secure",
    "global",
    "filesystem",
    "bugreport",
    "main_entry",
    "version",
    "lshal",
)


def _read_zip_texts(zip_path: Path, max_files: int = 400, max_file_bytes: int = 8_000_000) -> Dict[str, str]:
    texts: Dict[str, str] = {}
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        # Prefer likely text members
        ranked = sorted(
            names,
            key=lambda n: (
                0 if any(h in n.lower() for h in INTERESTING_NAME_HINTS) else 1,
                0 if n.lower().endswith((".txt", ".log", ".dump", "")) else 1,
                len(n),
            ),
        )
        count = 0
        for name in ranked:
            if name.endswith("/"):
                continue
            low = name.lower()
            if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".bin", ".so", ".apk", ".dex", ".oat", ".art", ".gz")):
                # still allow .gz of text later if needed; skip binaries
                if not low.endswith(".txt.gz"):
                    continue
            try:
                info = zf.getinfo(name)
                if info.file_size > max_file_bytes:
                    continue
                raw = zf.read(name)
            except Exception:
                continue
            try:
                text = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if len(text.strip()) < 8:
                continue
            texts[name] = text
            count += 1
            if count >= max_files:
                break
    return texts


def _read_tree_texts(root: Path, max_files: int = 400) -> Dict[str, str]:
    texts: Dict[str, str] = {}
    exts = {".txt", ".log", ".xml", ".csv", ".json", ".conf", ".prop", ".dump", ""}
    count = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in exts and path.suffix != "":
            continue
        try:
            if path.stat().st_size > 8_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        texts[str(path.relative_to(root))] = text
        count += 1
        if count >= max_files:
            break
    return texts


def _combined_blob(texts: Dict[str, str]) -> str:
    # Prefer dumpsys-ish members first for regex passes
    parts = []
    for name, text in texts.items():
        parts.append(f"\n<<<<< FILE {name} >>>>>\n{text}")
    return "\n".join(parts)


_TIME_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _first_timestamp_near(blob: str, keyword: str) -> str:
    idx = blob.lower().find(keyword.lower())
    if idx < 0:
        return ""
    window = blob[max(0, idx - 200) : idx + 200]
    m = _TIME_RE.search(window)
    return m.group("ts") if m else ""


def analyze_texts(findings: Findings, texts: Dict[str, str], source_label: str) -> None:
    iocs = load_iocs()
    host = iocs.get("host_clues", {})
    paired = host.get("paired_device_name", "tz-admin@android")
    pkg_needle = host.get("package_needle", "tianzeadmin")
    domains = iocs.get("network", {}).get("domains", [])
    needles = text_ioc_needles(iocs)
    blob = _combined_blob(texts)
    low = blob.lower()

    findings.add(
        "Info",
        "android",
        "bugreport",
        f"Parsed offline evidence: {source_label}",
        f"{len(texts)} text member(s)",
        source_label,
        signal_id="",
    )

    # Paired device
    if paired.lower() in low:
        when = _first_timestamp_near(blob, paired) or ""
        findings.add(
            "Critical",
            "android",
            "paired_device",
            f"Hardcoded paired device name found: {paired}",
            f"In {source_label} (wireless debugging / adb dump)",
            paired,
            signal_id="paired_device",
            event_time=when,
        )

    # Package
    if pkg_needle.lower() in low:
        when = _first_timestamp_near(blob, pkg_needle)
        findings.add(
            "Critical",
            "android",
            "package",
            "Package needle tianzeadmin present",
            f"In {source_label}",
            pkg_needle,
            signal_id="package",
            event_time=when,
        )

    # ADB port 5555
    if re.search(r"service\.adb\.tcp\.port\s*[:=]?\s*5555", blob) or re.search(
        r"adb(?:_tcp)?(?:_port)?[^0-9]{0,20}5555", low
    ):
        findings.add(
            "High",
            "android",
            "adb_port",
            "ADB listening on fixed port 5555",
            f"In {source_label}",
            "5555",
            signal_id="adb_port",
            event_time=_first_timestamp_near(blob, "5555"),
        )

    # Accessibility
    if "enabled_accessibility_services" in low or "accessibility" in low:
        # stronger if package needle nearby
        if pkg_needle.lower() in low or "tz" in low:
            # extract a short snippet
            m = re.search(r"enabled_accessibility_services[^\n]{0,200}", blob, re.I)
            snippet = m.group(0) if m else "accessibility services referenced"
            sev = "Critical" if pkg_needle.lower() in snippet.lower() or "tz" in snippet.lower() else "Medium"
            findings.add(
                sev,
                "android",
                "accessibility",
                "Accessibility services referenced in evidence",
                snippet[:500],
                "",
                signal_id="accessibility",
                event_time=_first_timestamp_near(blob, "accessibility"),
            )

    # Device admin
    if "device_admin" in low or "devicepolicy" in low or "device_owner" in low:
        findings.add(
            "Medium",
            "android",
            "device_admin",
            "Device admin / policy references in evidence",
            source_label,
            "",
            signal_id="device_admin",
        )

    # scrcpy / spake / keylog / silence
    for label, sid, sev, cat in (
        ("scrcpy", "filesystem_scrcpy", "High", "filesystem"),
        ("libspake2", "filesystem_spake", "High", "filesystem"),
        ("tz_keylog", "filesystem_keylog", "Critical", "filesystem"),
        ("ka_silence", "filesystem_silence", "High", "filesystem"),
    ):
        if label.lower() in low:
            findings.add(
                sev,
                "android",
                cat,
                f"Artifact needle `{label}` in evidence",
                source_label,
                label,
                signal_id=sid,
                event_time=_first_timestamp_near(blob, label),
            )

    # C2 domains
    for domain in domains:
        if domain.lower() in low:
            findings.add(
                "High",
                "android",
                "network",
                f"C2 domain referenced: {domain}",
                source_label,
                domain,
                signal_id="network_c2",
                event_time=_first_timestamp_near(blob, domain),
            )

    # Generic needle sweep (capped)
    hit_count = 0
    for needle in needles:
        if needle.lower() in low:
            # skip if already covered as structured signals
            if needle.lower() in (paired.lower(), pkg_needle.lower()) or needle.lower() in [d.lower() for d in domains]:
                continue
            sid = "apk_string"
            if "coindisco" in needle.lower():
                sid = "lure_url"
            findings.add(
                "High",
                "android",
                "apk_string",
                f"IoC string in {source_label}",
                f"Matched `{needle}`",
                needle,
                signal_id=sid,
            )
            hit_count += 1
            if hit_count >= 25:
                break

    # Heuristic timeline seeds from install / settings language if timestamps exist
    for kw, title in (
        ("packageadded", "Package install event nearby"),
        ("enabled_accessibility_services", "Accessibility setting referenced"),
        ("wireless debugging", "Wireless debugging referenced"),
        ("adb_enabled", "ADB enabled setting referenced"),
        (paired, "tz-admin pairing evidence"),
    ):
        when = _first_timestamp_near(blob, kw)
        if when:
            findings.add_timeline(when, title, source_label, kw)


def analyze_bugreport(findings: Findings, path: Path) -> None:
    path = Path(path)
    if not path.exists():
        findings.add("High", "android", "bugreport", "Bugreport path missing", str(path), "", signal_id="")
        return
    if path.is_dir():
        texts = _read_tree_texts(path)
        analyze_texts(findings, texts, f"dir:{path}")
        return
    if path.suffix.lower() == ".zip" or zipfile.is_zipfile(path):
        texts = _read_zip_texts(path)
        analyze_texts(findings, texts, f"bugreport:{path.name}")
        return
    # Single text dump
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        analyze_texts(findings, {path.name: text}, f"file:{path.name}")
    except OSError as exc:
        findings.add("Medium", "android", "bugreport", "Cannot read bugreport", str(path), str(exc))


def analyze_export_roots(findings: Findings, roots: Iterable[Path]) -> None:
    for root in roots:
        root = Path(root)
        if not root.exists():
            findings.add("Info", "android", "export", "Export root missing", str(root), "")
            continue
        if root.is_file() and (root.suffix.lower() == ".zip" or zipfile.is_zipfile(root)):
            analyze_bugreport(findings, root)
            continue
        # Hunt classic names
        texts = _read_tree_texts(root)
        analyze_texts(findings, texts, f"export:{root}")
        # Also hash-scan APKs inside export via caller
