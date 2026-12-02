"""Windows host hunter — dropped APKs, scrcpy/ADB staging, DNS/hosts, process clues."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence

from .common import (
    Findings,
    check_dns_against_iocs,
    grep_file_for_needles,
    iter_files,
    load_iocs,
    scan_paths_for_hashes,
    scan_text_blob,
    text_ioc_needles,
)


def _default_roots() -> List[Path]:
    home = Path.home()
    roots = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        Path(os.environ.get("TEMP", r"C:\Windows\Temp")),
        Path(r"C:\Users\Public\Downloads"),
    ]
    return [r for r in roots if r.exists()]


def _read_hosts() -> str:
    path = Path(r"C:\Windows\System32\drivers\etc\hosts")
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _dns_cache() -> str:
    try:
        proc = subprocess.run(
            ["ipconfig", "/displaydns"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _process_list() -> str:
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/V"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return ""


def hunt(roots: Optional[Sequence[str]] = None, skip_dns: bool = False) -> Findings:
    findings = Findings()
    iocs = load_iocs()
    needles = text_ioc_needles(iocs)

    scan_roots = [Path(p) for p in roots] if roots else _default_roots()
    findings.add("Info", "windows", "scope", "Sweep roots", ", ".join(str(r) for r in scan_roots) or "(none)")

    # Hash + string hunt for APKs / tools that may stage phone compromise from a PC
    scan_paths_for_hashes(
        findings,
        "windows",
        scan_roots,
        iocs,
        extensions={".apk", ".xapk", ".exe", ".dll", ".jar", ".zip", ".db", ".so", ".wav"},
    )

    for path in iter_files(
        scan_roots,
        {".apk", ".txt", ".log", ".json", ".xml", ".conf", ".cfg", ".ps1", ".bat", ".cmd", ".js"},
    ):
        hits = grep_file_for_needles(path, needles)
        for hit in hits[:5]:
            findings.add(
                "High",
                "windows",
                "file_string",
                f"IoC string in {path.name}",
                str(path),
                hit,
            )

    # Hosts file
    hosts = _read_hosts()
    if hosts:
        scan_text_blob(findings, "windows", "hosts", "hosts file", hosts, needles)

    # DNS cache
    if not skip_dns:
        cache = _dns_cache()
        if cache:
            scan_text_blob(findings, "windows", "dns_cache", "ipconfig /displaydns", cache, iocs.get("network", {}).get("domains", []))
        check_dns_against_iocs(findings, "windows", iocs)

    # Processes: adb / scrcpy can be legitimate — High with context
    procs = _process_list()
    for name in ("adb.exe", "scrcpy.exe", "scrcpy-server"):
        if name.lower() in procs.lower():
            findings.add(
                "Medium",
                "windows",
                "process",
                f"{name} is running",
                "Legitimate developer use is common; correlate with TZRat IoCs / unexpected APK drops",
                name,
            )

    # Prefetch / recent download name hints (light)
    for path in iter_files(scan_roots, {".apk"}):
        low = path.name.lower()
        if "chrome" in low and "google" not in low:
            findings.add(
                "Medium",
                "windows",
                "filename",
                "Chrome-named APK on disk",
                str(path),
                path.name,
            )

    if not any(f.severity in ("Critical", "High") for f in findings.items):
        findings.add(
            "Info",
            "windows",
            "summary",
            "No high-confidence TZRat host indicators",
            "Pattern hunter only — complements AV/EDR",
        )
    return findings
